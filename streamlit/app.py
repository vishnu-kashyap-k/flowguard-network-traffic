# FlowGuard - Network Traffic Profiling and Anomaly Detection dashboard
import streamlit as st
import pandas as pd
import joblib
import plotly.express as px
from pathlib import Path
import ipaddress

st.set_page_config(page_title='FlowGuard', layout='wide')

# folder paths (works from any folder)
BASE = Path(__file__).resolve().parent.parent
DATA = BASE / 'data' / 'cleaned'
MODELS = BASE / 'models'

# short names for the 9 K-Means clusters (from notebook 06 profiles)
CLUSTER_NAMES = {0: 'TCP 1-packet SYN+RST', 1: 'TCP long sessions', 2: 'UDP short fast',
                 3: 'TCP large responses', 4: 'TCP long no data', 5: 'UDP 1-packet',
                 6: 'UDP long slow', 7: 'TCP SYN only', 8: 'UDP short'}

# load data once (cached)
@st.cache_data
def load_data():
    full = pd.read_parquet(DATA / 'full_scored.parquet')
    labels = pd.read_parquet(DATA / 'labels.parquet')
    raw = pd.read_parquet(DATA / 'cicids_sample.parquet')
    features = pd.read_parquet(DATA / 'features.parquet')
    pca_2d = pd.read_parquet(DATA / 'pca_2d.parquet')
    return full, labels, raw, features, pca_2d

# load models once (cached)
@st.cache_resource
def load_models():
    nn = joblib.load(MODELS / 'similarity_nn.pkl')
    return nn

full, labels, raw, features, pca_2d = load_data()
nn = load_models()

# sidebar menu
st.sidebar.title('FlowGuard')
st.sidebar.caption('Network traffic profiling and anomaly detection')
page = st.sidebar.radio('Go to', ['Overview', 'Clusters', 'Anomalies', 'Similarity Search',
                                  'Day-wise Patterns', 'About'])

# ---------------- Overview ----------------
if page == 'Overview':
    st.title('Network Traffic Overview')
    st.caption('All cleaned flows scored with the saved K-Means and Isolation Forest pipelines.')

    # KPI cards
    c1, c2, c3, c4 = st.columns(4)
    c1.metric('Total Records', f"{len(full):,}")
    c2.metric('Clusters', full['Cluster'].nunique())
    c3.metric('Anomalies Detected', f"{full['IF Anomaly'].sum():,}")
    c4.metric('Anomaly Rate', f"{full['IF Anomaly'].mean() * 100:.2f}%")

    # traffic by cluster (donut) and by service (bar)
    left, right = st.columns(2)
    by_cluster = full['Cluster'].map(CLUSTER_NAMES).value_counts().reset_index()
    by_cluster.columns = ['Cluster', 'Flows']
    left.plotly_chart(px.pie(by_cluster, names='Cluster', values='Flows', hole=0.5,
                             title='Traffic by cluster'), use_container_width=True)

    by_service = full['Service'].value_counts().reset_index()
    by_service.columns = ['Service', 'Flows']
    right.plotly_chart(px.bar(by_service, x='Service', y='Flows', log_y=True,
                              title='Flows by service (log scale)'), use_container_width=True)
# ---------------- Clusters ----------------
elif page == 'Clusters':
    st.title('Traffic Clusters (K-Means, k = 9)')
    st.caption('k chosen with the elbow plot and three metrics (notebook 06). Labels are used only to describe clusters after training.')

    # clustering metrics from notebook 06
    c1, c2, c3 = st.columns(3)
    c1.metric('Silhouette (higher is better)', '0.530')
    c2.metric('Davies-Bouldin (lower is better)', '0.874')
    c3.metric('Calinski-Harabasz (higher is better)', '55,296')

    # 2D PCA view (20k points so the chart stays fast)
    view = pca_2d.join(labels[['Cluster', 'Traffic Type']]).sample(20000, random_state=42)
    view['Cluster name'] = view['Cluster'].map(CLUSTER_NAMES)
    color_by = st.radio('Colour points by', ['Cluster name', 'Traffic Type'], horizontal=True)
    fig = px.scatter(view, x='PC1', y='PC2', color=color_by, opacity=0.6,
                     title='2D PCA view (20,000 sample flows)')
    fig.update_traces(marker=dict(size=3))
    st.plotly_chart(fig, use_container_width=True)

    # cluster profile table (medians from raw sample)
    prof = raw.join(labels[['Cluster', 'Traffic Type']])
    profile = prof.groupby('Cluster').agg(
        Flows=('Cluster', 'size'),
        Duration_s=('Flow Duration', lambda s: round(s.median() / 1e6, 2)),
        Fwd_packets=('Total Fwd Packet', 'median'),
        Bwd_bytes=('Total Length of Bwd Packet', 'median'),
        Attack_pct=('Traffic Type', lambda s: round((s == 'Attack').mean() * 100, 1)))
    profile.insert(0, 'Name', profile.index.map(CLUSTER_NAMES))
    st.subheader('Cluster profiles (median values)')
    st.dataframe(profile, use_container_width=True)

    # labels inside one cluster
    pick = st.selectbox('See which labels are inside a cluster', list(CLUSTER_NAMES.keys()),
                        format_func=lambda c: f'{c} - {CLUSTER_NAMES[c]}')
    st.dataframe(labels.loc[labels['Cluster'] == pick, 'Label'].value_counts().rename('Flows'),
                 use_container_width=True)

# ---------------- Anomalies ----------------
elif page == 'Anomalies':
    st.title('Anomalous Flows - Needs Investigation')
    st.warning('An anomaly means "unusual", not "attack". Flagged flows should be reviewed by an analyst.')

    c1, c2, c3 = st.columns(3)
    c1.metric('Flows in sample', f"{len(labels):,}")
    c2.metric('Isolation Forest anomalies', f"{labels['IF Anomaly'].sum():,}")
    c3.metric('Flagged by both IF and LOF', f"{labels['Both'].sum():,}")

    # score histogram with cut-off line
    cutoff = labels.loc[labels['IF Anomaly'] == 1, 'IF Score'].min()
    fig = px.histogram(labels, x='IF Score', nbins=100, log_y=True,
                       title='Anomaly score distribution (log scale)')
    fig.add_vline(x=cutoff, line_dash='dash', line_color='red', annotation_text='anomaly cut-off')
    st.plotly_chart(fig, use_container_width=True)

    # filters
    st.subheader('Top anomalous records')
    f1, f2, f3 = st.columns(3)
    top_n = f1.slider('Show top', 10, 200, 20, step=10)
    proto = f2.selectbox('Protocol', ['All', 'TCP', 'UDP', 'ICMP'])
    both_only = f3.checkbox('Only flows flagged by both methods')

    # build table
    cols = ['Src IP dec', 'Dst IP dec', 'Protocol', 'Dst Port', 'Flow Duration', 'Total Fwd Packet',
            'Total Bwd packets', 'Total Length of Fwd Packet', 'Total Length of Bwd Packet']
    table = raw[cols].join(labels[['IF Score', 'IF Anomaly', 'Both', 'Label']])
    table = table[table['IF Anomaly'] == 1]
    if proto != 'All':
        table = table[table['Protocol'] == {'TCP': 6, 'UDP': 17, 'ICMP': 1}[proto]]
    if both_only:
        table = table[table['Both'] == 1]
    table = table.sort_values('IF Score', ascending=False).head(top_n)

    show = pd.DataFrame({
        'Src IP': table['Src IP dec'].apply(lambda x: str(ipaddress.ip_address(int(x)))),
        'Dst IP': table['Dst IP dec'].apply(lambda x: str(ipaddress.ip_address(int(x)))),
        'Protocol': table['Protocol'].map({6: 'TCP', 17: 'UDP', 1: 'ICMP'}),
        'Dst Port': table['Dst Port'],
        'Duration (s)': (table['Flow Duration'] / 1e6).round(2),
        'Bytes': table['Total Length of Fwd Packet'] + table['Total Length of Bwd Packet'],
        'Packets': table['Total Fwd Packet'] + table['Total Bwd packets'],
        'Anomaly Score': table['IF Score'].round(3),
        'Both methods': table['Both'].map({1: 'Yes', 0: 'No'}),
        'Label (for checking only)': table['Label']})
    st.dataframe(show, use_container_width=True, hide_index=True)
    st.download_button('Download as CSV', show.to_csv(index=False), 'top_anomalies.csv')

# ---------------- Similarity Search ----------------
elif page == 'Similarity Search':
    st.title('Similar Flow Search')
    st.caption('Cosine similarity on the same 26 scaled features (notebook 09). Labels are used only to pick an example flow and to check results.')

    # choose a flow and K
    s1, s2, s3 = st.columns(3)
    pick_label = s1.selectbox('Pick a flow type to start from', sorted(labels['Label'].unique()))
    options = labels.index[labels['Label'] == pick_label][:50]
    query_idx = s2.selectbox('Flow ID', options)
    k = s3.slider('Number of similar flows (K)', 5, 50, 10)

    show_cols = ['Protocol', 'Dst Port', 'Flow Duration', 'Total Fwd Packet',
                 'Total Length of Fwd Packet', 'Total Length of Bwd Packet']
    st.subheader('Selected flow')
    st.dataframe(raw.loc[[query_idx], show_cols].join(labels[['Cluster', 'IF Anomaly', 'Label']]),
                 use_container_width=True)

    # retrieve and rank (query itself removed)
    dist, idx = nn.kneighbors(features.loc[[query_idx]], n_neighbors=k + 1)
    found = features.index[idx[0]]
    result = raw.loc[found, show_cols].join(labels[['Cluster', 'IF Anomaly', 'Label']])
    result['Similarity'] = (1 - dist[0]).round(4)
    result = result[result.index != query_idx].head(k)
    result.insert(0, 'Rank', range(1, len(result) + 1))

    # how many results have the same type (Precision@K for this search)
    same = (result['Label'] == pick_label).mean()
    st.subheader(f'Top {k} similar flows')
    st.metric(f'Same type as selected flow (Precision@{k})', f'{same * 100:.0f}%')
    st.dataframe(result, use_container_width=True)

# ---------------- Day-wise Patterns ----------------
elif page == 'Day-wise Patterns':
    st.title('Day-wise Traffic Patterns')
    st.caption('All cleaned flows. Day is used only for this comparison, never as a model input.')

    # add Day (from cleaned file) and Normal/Attack type to the full results (cached)
    @st.cache_data
    def load_days():
        d = full.join(pd.read_parquet(DATA / 'cicids_cleaned.parquet', columns=['Day']))
        d['Traffic Type'] = 'Normal'
        d.loc[(d['Label'] != 'BENIGN') & (~d['Label'].str.contains('Attempted')), 'Traffic Type'] = 'Attack'
        return d

    days = load_days()
    order = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']

    # summary table per day
    summary = days.groupby('Day').agg(
        Flows=('Label', 'size'),
        Attack_pct=('Traffic Type', lambda s: round((s == 'Attack').mean() * 100, 1)),
        Anomaly_pct=('IF Anomaly', lambda s: round(s.mean() * 100, 2))).reindex(order)
    st.dataframe(summary, use_container_width=True)

    # normal vs attack per day, and anomaly rate per day
    left, right = st.columns(2)
    by_type = days.groupby(['Day', 'Traffic Type']).size().reset_index(name='Flows')
    left.plotly_chart(px.bar(by_type, x='Day', y='Flows', color='Traffic Type',
                             category_orders={'Day': order},
                             color_discrete_map={'Normal': 'lightgrey', 'Attack': 'red'},
                             title='Normal vs attack flows per day'), use_container_width=True)
    right.plotly_chart(px.bar(summary.reset_index(), x='Day', y='Anomaly_pct',
                              title='Anomaly rate per day (%)'), use_container_width=True)

    # cluster mix per day (100% stacked)
    mix = days.groupby(['Day', 'Cluster']).size().reset_index(name='Flows')
    mix['Cluster'] = mix['Cluster'].map(CLUSTER_NAMES)
    fig = px.bar(mix, x='Day', y='Flows', color='Cluster', category_orders={'Day': order},
                 title='Cluster mix per day (% of flows)')
    fig.update_layout(barnorm='percent')
    st.plotly_chart(fig, use_container_width=True)

    # attack types per day
    attacks = days[days['Traffic Type'] == 'Attack']
    st.subheader('Attack types per day (labels, for checking only)')
    st.dataframe(pd.crosstab(attacks['Label'], attacks['Day']).reindex(columns=order, fill_value=0),
                 use_container_width=True)

# ---------------- About ----------------
elif page == 'About':
    st.title('About FlowGuard')
    st.markdown("""
**FlowGuard** groups network flows into traffic profiles, flags unusual flows for investigation,
and finds flows similar to a chosen one. It uses **unsupervised learning**: labels are never model inputs,
only used afterwards to check results.

**Data:** CICIDS-2017 (corrected version), 5 days of lab traffic, 2,099,971 flows.
After cleaning: 2,094,705 flows. Models trained on a 100,566-flow stratified sample.

**Features:** 14 numeric flow features (duration, packets, bytes, timing, TCP flags) + Protocol + Service
(grouped from destination port) → 26 columns after log scaling and one-hot encoding.
IPs, ports, timestamp, day and labels are excluded from the models.

**Methods**
| Task | Method |
|---|---|
| Traffic profiles | K-Means (k = 9), compared with hierarchical clustering |
| Unusual flows | Isolation Forest, LOF, DBSCAN noise |
| Visualisation | PCA and t-SNE |
| Similar flows | Cosine similarity (nearest neighbours) |

**Key results**
- K-Means k = 9: Silhouette 0.530, Davies-Bouldin 0.874. Flood and scan attacks form their own clusters.
- Isolation Forest catches rare odd attacks (Heartbleed, Infiltration, slow DoS); LOF catches web attacks. They complement each other.
- Similarity search: Precision@10 about 0.99 on random flows; most attack types retrieved with high precision.
- Pipelines score all 2.09M flows in seconds.

**Limitations**
- An anomaly is *unusual*, not proof of an attack. Flagged flows need analyst review.
- No single metric proves attack detection.
- Web attacks look alike in flow data (no payload content), so they get mixed up.
- Lab data from 2017; real networks will differ.
- DBSCAN and t-SNE were run on smaller samples because of memory and time.
- The sample over-represents rare attacks (minimum 100 per label).
""")