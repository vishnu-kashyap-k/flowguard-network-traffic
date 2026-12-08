# FlowGuard – Network Traffic Profiling and Anomaly Detection

FlowGuard groups network flows into traffic profiles, flags unusual flows for investigation, and finds flows that are similar to a chosen flow. It uses **unsupervised learning** on the CICIDS-2017 dataset. Labels are never used as model inputs. They are only used after training to check the results.

## Dataset

- CICIDS-2017 (corrected version), from Hugging Face: `bvk/CICIDS-2017`
- 5 CSV files (Monday to Friday), 2,099,971 flows, 89 columns (+ Day added)
- After cleaning: 2,094,705 flows (0.25% removed)
- Models are trained on a 100,566-flow stratified sample (by Label, minimum 100 per label)

## Project structure

```
flowguard-network-traffic/
├── data/                  # not on GitHub (created by the notebooks)
│   ├── raw/               # downloaded CSV files
│   └── cleaned/           # cleaned data, sample, features, results (parquet)
├── docs/                  # # column groups, column profile, final presentation
├── models/                # saved preprocessor, models and pipelines (.pkl)
├── notebooks/             # 01 to 10
├── streamlit/app.py       # dashboard
├── requirements.txt
└── README.md
```

## Setup

```
pip install -r requirements.txt
```

Download the data into `data/raw` (run from the project folder):

```
python -c "from huggingface_hub import snapshot_download; snapshot_download(repo_id='bvk/CICIDS-2017', repo_type='dataset', local_dir='data/raw')"
```

## Notebooks (run in this order)

| Notebook | What it does |
|---|---|
| 01_data_understanding | Load the 5 days, memory reduction, columns, labels, protocols, ports |
| 02_data_quality_analysis | Checks only: missing, infinite, duplicates, negative and invalid values, mostly-zero columns |
| 03_data_cleaning | Remove exact duplicates, negative header lengths, Protocol 0; save cleaned data and stratified sample |
| 04_eda | Distributions, normal vs attack, day-wise traffic, TCP flags, high-volume flows, correlations |
| 05_feature_engineering | Service groups from Dst Port, feature selection (14 numeric + Protocol + Service), log + scaling + one-hot |
| 06_clustering | K-Means (elbow + 3 metrics, k = 9), hierarchical comparison, cluster profiles, Group D experiment |
| 07_anomaly_detection | DBSCAN (k-distance eps), Isolation Forest, LOF, evaluation against labels |
| 08_dimensionality_reduction | PCA explained variance, PCA and t-SNE plots |
| 09_similarity_retrieval | Cosine similarity search, Precision@K and Recall@K |
| 10_save_models | Reusable sklearn pipelines, consistency check, scoring the full data, saving |

The notebooks create the files in `data/cleaned` and `models`, so run them once before starting the dashboard.

## Dashboard

```
streamlit run streamlit/app.py
```

Pages: Overview, Clusters, Anomalies, Similarity Search, Day-wise Patterns, About.

## Features used

- **Numeric (14):** Flow Duration, Total Fwd Packet, Total Length of Fwd Packet, Total Length of Bwd Packet, Flow Bytes/s, Down/Up Ratio, Flow IAT Std, Flow IAT Min, Fwd IAT Mean, Idle Mean, SYN Flag Count, FIN Flag Count, RST Flag Count, Bwd Init Win Bytes
- **Categorical (2):** Protocol, Service (grouped from Dst Port)
- **Not used:** Src/Dst IP, Src Port, Timestamp, Day, Label, Attempted Category, mostly-zero columns and highly correlated duplicates

## Key results

- **Clustering:** K-Means with k = 9 (Silhouette 0.530, Davies-Bouldin 0.874, Calinski-Harabasz 55,296). It did slightly better than hierarchical clustering on a 10k sample. Flood and scan attacks form their own clusters.
- **Anomaly detection:** overall precision against labels is low (IF 0.27, LOF 0.30), because big attacks are repetitive and form clusters instead of outliers. Per attack type, Isolation Forest catches rare odd attacks (Heartbleed, Infiltration, slow DoS) and LOF catches web attacks, so the methods complement each other.
- **Visualisation:** the first 2 PCA components keep 64.7% of the variance. t-SNE shows the clusters and attack types as separate groups.
- **Similarity search:** Precision@10 = 0.987 on 1000 random flows. Most attack types are retrieved with high precision; web attacks get mixed with each other.
- **Pipeline performance:** training takes 2.6 s on the sample; scoring all 2,094,705 flows takes about 16 s. Results match the notebooks 100%.

## Limitations

- An anomaly means "unusual", not "attack". Flagged flows need analyst review.
- No single metric proves attack detection.
- Flow data has no payload content, so web attacks look alike.
- Lab data from 2017; real networks will differ.
- DBSCAN and t-SNE were run on smaller samples because of memory (8 GB RAM) and time.
- The sample over-represents rare attacks (minimum 100 per label).

## Tools

Python, pandas, NumPy, scikit-learn, matplotlib, seaborn, plotly, Streamlit, joblib, pyarrow
