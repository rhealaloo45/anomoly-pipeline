# Anomaly Detection Pipeline Architecture

This document outlines the end-to-end architecture, data flows, and machine learning methodologies behind the high-performance Log Anomaly Detection Pipeline.

## 1. High-Level System Architecture

The pipeline is designed to rapidly process extremely low-anomaly workloads (approx. ~0.015% anomaly rate) within a strict 60-second budget for up to 200,000 logs.

```mermaid
flowchart TD
    A[Raw Log File Upload] --> B(Log Parser)
    B -->|Failed Parses| X[Discard Silently]
    B --> C(Feature Engineering)
    
    subgraph Machine Learning Detectors
    C -->|Vectorized OHE| D1(Autoencoder)
    C -->|Label Encoded| D2(Isolation Forest)
    C -->|Label Encoded| D3(One-Class SVM)
    C -->|Label Encoded| D4(Local Outlier Factor)
    end
    
    D1 --> E{Ensemble Voter}
    D2 --> E
    D3 --> E
    D4 --> E
    
    E -->|Majority Vote| F[Anomalies Filtered]
    E -->|Normal Logs| Y[Ignored]
    
    F --> G(HDBSCAN Clustering)
    G --> H[Anomaly Clusters]
    
    H --> I(Parallel LLM Dispatch)
    I -->|Cluster Stats & Logs| J[Azure OpenAI GPT-4o-mini]
    
    J -->|JSON Taxonomy| K[Classified Attack Clusters]
    
    K --> L(Results Exporter)
    F -->|Raw Scores| L
    
    L --> M[(results.json)]
    L --> N[(results.csv)]
```

## 2. Component Breakdown

### 2.1 Ingestion & Parsing (`log_parser.py`)
Logs arrive natively wrapped in various syslog boundaries (Standard, Broken timestamps, Quoted CSV wrappers, Malformed SQLi attack strings). 
- A heavily optimized, compiled Regex strategy attempts parsing.
- If a CSV contains un-sniffable single-column raw logs, the engine gracefully reverts to reading the textual lines identically.
- Zero-exception dropping guarantees that malformed inputs do not crash the primary analytic execution loop.

### 2.2 Feature Engineering (`ingestor.py`)
Fully vectorized via `pandas` and `numpy`. Avoids `O(n^2)` native python row evaluations. 
Constructs two feature planes:
- `feat_ae` (Autoencoder): Uses one-hot encoding for categorical variables (HTTP Methods).
- `feat_tree` (Tree algorithms): Uses Label Encoding.
**Specialised Security Variables:** Generates URL Depth, Query Length, Path Entropy, and boolean flagging against targeted attack patterns (`../`, `%2f`, `union`, `<script`).

### 2.3 Detection Engine (`detector.py` & `ensemble.py`)
Utilises a highly specialised 4-model ensemble strategy. Since the anomaly rate is effectively ~0%, they are heavily tailored during the `train.py` offline phase.

**1. Autoencoder (TensorFlow):**
- Learns the exact topological structure of typical network logs.
- Threshold mapping enforces `mean + 2.5 * std` of MSE on the training data.
- Squashes errors via Sigmoid gating.

**2. Isolation Forest (Scikit-Learn):**
- Builds a partitioned tree architecture on `feat_tree`.
- Injects 5% percentile safety thresholds ensuring no Zero-Anomaly crashes happen.

**3. One-Class SVM:**
- Sub-sampled directly to an upper ceiling of 5,000 logs to bypass `O(n^2)` scaling limitations while retaining mapping topology.
- Fed via Gaussian RBF kernels mapped via a pre-saved `StandardScaler`.

**4. Local Outlier Factor:**
- Scans `n_neighbors=20` isolating spatial density anomalies within standard user interactions.

**Ensemble Consensus:** A `vote_count` metric consolidates outputs. An alert triggers if $\ge \text{ceil}(n / 2)$ models raise a flag. The `fused_score` maps global deviation mathematically.

### 2.4 Unsupervised Clustering (`clusterer.py`)
Post-ensemble, the entire pipeline sheds the ~199,970 "normal" rows and maps the ~30 anomalies via `HDBSCAN` on Euclidean distances.
- Prevents the LLM API from being overwhelmed with individual logs.
- Generates descriptive aggregations representing mathematical vectors and PCA reductions per attack pool.

```mermaid
sequenceDiagram
    participant Ensemble
    participant HDBSCAN
    participant PCA
    participant LLM
    Ensemble->>HDBSCAN: Anomaly DataFrame
    HDBSCAN->>PCA: Generate 2D Vectors for UI
    HDBSCAN->>LLM: Pass Top 5 Representative Logs
    LLM-->>HDBSCAN: Return mapped Attack Topology
```

### 2.5 LLM Chain-of-Thought Classifier (`llm.py`)
- Dispatched securely & completely asynchronously via `ThreadPoolExecutor(max_workers=6)` pushing cluster metrics identically.
- Prompt strictly forces the `gpt-4o-mini` architecture to return exactly ONE predefined taxonomy threat (e.g. `SQL Injection`, `Path Traversal`, `Recon / Scanner`).
- Any failures or small clustered groups ($n \le 1$) implicitly bypass the LLM phase mapping as `Unknown`.

### 2.6 Persistence (`exporter.py` & `app.py`)
The Flask web server generates robust fallback parameters. If active viewing files (`results.csv`) are blocked or possessed by a system read-lock (like Excel), the `exporter.py` automatically maps arrays equivalently onto safe `results_new.csv` backups stopping `PermissionError` (HTTP 500) failures entirely.
