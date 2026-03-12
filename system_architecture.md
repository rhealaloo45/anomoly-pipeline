# Anomaly Detection Pipeline — System Architecture

> **Version:** 2.0 — Hybrid ML + Signature Detection  
> **Last Updated:** March 2026

---

## 1. High-Level System Overview

The pipeline is a dual-engine threat detection system built to process extremely low-anomaly workloads (~0.015% anomaly rate) across files of up to 200,000 logs. It combines **deterministic regex-based signature matching** with **4-model ML ensemble voting**, then uses **Azure OpenAI GPT-4o-mini** for semantic threat classification.

```mermaid
flowchart TD
    A[Raw Log File Upload\nApache Combined / Syslog Wrapped] --> B(Stage 1: Log Parser\nlog_parser.py)
    B -->|Zero-exception drop| C(Stage 2: Feature Engineering\ningestor.py)
    C -->|19 URL security features| D(Stage 3: Signature Engine\nsignature_engine.py)
    C --> E

    subgraph ML["Stage 4: 4-Model ML Ensemble (ensemble.py)"]
        E1(Autoencoder\nfeat_ae — OHE)
        E2(Isolation Forest\nfeat_tree — Label Enc)
        E3(One-Class SVM\nfeat_tree — subsampled)
        E4(Local Outlier Factor\nfeat_tree — n_neighbors=20)
    end

    C --> E1
    C --> E2
    C --> E3
    C --> E4
    D -->|signature_mask + hits| E{Stage 5: Vote Merge}

    E1 --> E
    E2 --> E
    E3 --> E
    E4 --> E

    E -->|final_mask = ML | Signature| F[Stage 5: Confidence Tiers]
    F -->|confirmed / ml_only / sig_only| G(Stage 6: HDBSCAN Clustering\nclusterer.py)
    
    G --> H[Stage 7: Azure OpenAI GPT-4o-mini\nParallel Dispatch llm.py]
    H -->|attack_type, severity,\nconfidence, classification_source| I(Stage 8: Export\nexporter.py)
    
    I --> J[(results.json)]
    I --> K[(results.csv)]
    I --> L[(results_cache.json)]
    L --> M[Flask API\napp.py — Port 8000]
```

---

## 2. Log Format Support

The parser (`log_parser.py`) handles all Apache Combined Log Format variants wrapped in syslog envelopes. Zero exceptions are thrown — malformed records are silently dropped.

| Variant | Example |
|---|---|
| Standard | `<150>Feb 18 ... httpd[pid]: ip1 ip2 - - [timestamp] "GET /path HTTP/1.1" 200 bytes ms` |
| With port + vhost | `<150>Feb 18 ... httpd[pid]: ip1 ip2 port vhost - - [timestamp] "GET /path" 200 bytes ms` |
| Quoted CSV | Lines wrapped in outer quotes from CSV export |
| Malformed/Attack | SQL payloads, long query strings, double-encoded characters |

---

## 3. Feature Engineering (`ingestor.py`)

All features are fully vectorised using pandas/numpy — no Python-level row iteration.

### 3.1 Base Features
| Feature | Description |
|---|---|
| `status_code` | HTTP response code |
| `bytes_transferred_log1p` | Log-scaled response bytes |
| `response_time_ms_log1p` | Log-scaled response latency |
| `path_entropy` | Shannon entropy of the URL path |

### 3.2 URL Security Features (NEW in v2.0)
| Feature | Description |
|---|---|
| `url_length` | Combined length of url_path + query_string |
| `url_depth` | Count of `/` in URL path |
| `query_length` | Length of query string |
| `param_count` | Number of GET parameters |
| `pct_encoded_count` | Count of `%` characters (encoding density) |
| `double_encoded` | Binary flag: `%25` or `%2525` present |
| `url_entropy` | Shannon entropy of full URL |
| `query_entropy` | Shannon entropy of query string only |
| `dotdot_count` | Count of `..` after double-URL-decoding |
| `slash_ratio` | `url_depth / url_length` |
| `sql_keyword_count` | Count of SQL keywords in URL |
| `single_quote_count` | Count of `'` + `%27` |
| `special_char_score` | Sum of `< > ( ) { } [ ] ; \| \` $` |
| `sensitive_extension` | 1 if URL ends in `.php .sql .bak .env .git` etc. |
| `has_suspicious_pattern` | Legacy broad-pattern flag |

### 3.3 Dual Feature Planes

```mermaid
flowchart LR
    F[Feature DataFrame]
    F -->|+ OHE method_GET, method_POST...| AE[feat_ae\n29 columns\nAutoencoder Input]
    F -->|+ http_method_enc integer| T[feat_tree\n20 columns\nTree Model Input]
```

---

## 4. Signature Engine (`signature_engine.py`)

The signature engine is a **deterministic, zero-ML** threat detector. It runs **before** ML detection on every row.

### 4.1 Architecture

```mermaid
flowchart TD
    A[Raw DataFrame] --> B[Build scan_target column\nurl_path + query_string + user_agent]
    B --> C[Double-decode URL encoding\nurllib.parse.unquote twice then lowercase]
    C --> D{Per-category vectorised\nstr.contains on full column}
    D -->|Path Traversal matches| M1[../  etc/passwd  /windows/system32]
    D -->|SQL Injection matches| M2[SELECT UNION sleep\(\) 0x... OR 1=1]
    D -->|XSS matches| M3[script onerror= javascript: alert\(\)]
    D -->|OS Command Injection| M4[;cat |ls backtick /bin/bash]
    D -->|SSRF matches| M5[169.254.169.254 localhost file:///]
    D -->|Recon/Scanner| M6[sqlmap nikto .env .git/config /wp-admin]
    D -->|Deserialization| M7[rO0AB O:N: __reduce__ ysoserial]
    D -->|SSTI matches| M8[jinja2 freemarker ERB]
    M1 & M2 & M3 & M4 & M5 & M6 & M7 & M8 --> R[signature_mask: bool array N\nsignature_hits: dict row_idx → categories]
```

### 4.2 Performance Design
- All **100+ regex patterns pre-compiled at module load time** — never compiled inside a loop
- One `str.contains()` call per category (patterns joined with `|` into a single alternation)
- Per-row `signature_hits` dict built **only for flagged rows** — avoids iterating all 200k rows
- Target: **< 5 seconds for 200,000 rows**

### 4.3 Signature Categories

| Category | Key Patterns |
|---|---|
| Path Traversal / LFI | `../` `%2e%2e` `%252e%252e` `etc/passwd` `/windows/system32` |
| SQL Injection | `SELECT`, `UNION`, `sleep()`, `OR 1=1`, `0x[hex]`, hex encoding |
| Cross-Site Scripting | `<script`, `onerror=`, `javascript:`, `alert()`, `document.cookie` |
| OS Command Injection | `;cat` `\|ls` `` `cmd` `` `$(subshell)` `/bin/bash` `powershell` |
| SSRF | `169.254.169.254`, `localhost`, `file:///`, internal IP ranges |
| Recon / Scanner | `sqlmap`, `nikto`, `.git/config`, `/phpmyadmin`, `/actuator/heapdump` |
| Insecure Deserialization | `rO0AB` (Java), `O:N:` (PHP), `__reduce__` (Python pickle) |
| SSTI | `{{...}}` (Jinja2), `${...}` (Freemarker), `<%=...%>` (ERB) |

---

## 5. Ensemble Voting (`ensemble.py`)

### 5.1 Vote Merge Logic

```mermaid
flowchart LR
    ML[ML vote_count >= ceil N/2] --> FINAL
    SIG[signature_mask any match] --> FINAL
    FINAL{final_mask = ML OR Signature}
    FINAL -->|both agree| C1[confirmed\nscore floor 0.75]
    FINAL -->|ML only| C2[ml_only\nscore floor unchanged]
    FINAL -->|signature only| C3[sig_only\nscore floor 0.60]
```

### 5.2 Fused Score Floors

| Tier | Condition | Score Floor |
|---|---|---|
| `confirmed` | ML ≥ threshold **AND** signature match | **0.75** |
| `sig_only` | Signature match, ML below threshold | **0.60** |
| `ml_only` | ML ≥ threshold, no signature | Unchanged |

### 5.3 Output per Row
Every row in `df_res` carries:
- `is_anomaly` — boolean final decision
- `vote_count` — number of ML models that flagged
- `fused_score` — mean ML score with floor applied
- `confidence_tier` — `"confirmed"` / `"ml_only"` / `"sig_only"`
- `matched_signatures` — list of matched attack category strings
- `is_critical` — top 10% by fused_score within anomaly set

---

## 6. Clustering (`clusterer.py`)

HDBSCAN is applied **only to the anomaly subset** (typically ~30–500 rows from 200k).

### 6.1 Feature Selection for Clustering

The clustering step uses a **security-semantics-aware** feature subset so that similar attack types naturally group together:

```python
CLUSTER_FEATURE_COLS = [
    "status_code", "bytes_transferred_log1p", "response_time_ms_log1p",
    "http_method_enc",
    "url_entropy",        # attack URLs are higher entropy
    "dotdot_count",       # traversal attacks cluster together
    "sql_keyword_count",  # SQLi attacks cluster together
    "special_char_score", # injection payloads
    "pct_encoded_count",  # evasion encoding density
    "query_length",       # long queries = payload carriers
    "double_encoded",     # double-encoding evasion
    "sensitive_extension" # scanner/recon patterns
]
```

### 6.2 Cluster Enrichment
Each cluster summary includes:
- `representative_logs` — top 5 by fused_score, **with their `matched_signatures`**
- `dominant_signature` — most common matched signature category in cluster (used by LLM)
- `mean_fused_score`, `failure_rate`, `top_source_ips`, `top_methods`

---

## 7. LLM Classification (`llm.py`)

### 7.1 Prompt Strategy

Each cluster is independently dispatched to Azure OpenAI GPT-4o-mini via `ThreadPoolExecutor(max_workers=6)`.

The prompt now includes:
- **Full URL** (path + query string) — not just path alone
- **Per-log `matched_signatures`** — direct hint to the LLM
- **`dominant_signature`** — cluster-level signature context
- **Security instruction** forcing the model to prioritise URL payload over status codes

### 7.2 Confidence Fallback Override

```mermaid
flowchart TD
    LLM[LLM returns confidence] --> CHECK{confidence < 0.6\nAND dominant_signature present?}
    CHECK -->|Yes| OVERRIDE[Override attack_type = dominant_signature\nSet confidence = 0.85\nclassification_source = signature_override]
    CHECK -->|No| KEEP[Keep LLM result\nclassification_source = llm or llm+signature]
```

### 7.3 Classification Sources

| Value | Meaning |
|---|---|
| `llm` | LLM result used, no signature matched |
| `llm+signature` | LLM result used, signature also matched (confirmation) |
| `signature_override` | LLM was uncertain (< 0.6), signature took over |
| `none` | LLM skipped (no API key or cluster too small) |

### 7.4 Attack Taxonomy (21 categories)
`SQL Injection`, `Cross-Site Scripting (XSS)`, `Path Traversal / LFI`, `OS Command Injection`, `Remote Code Execution (RCE)`, `SSTI`, `SSRF`, `Insecure Deserialization`, `Broken Authentication`, `Sensitive Information Disclosure`, `IDOR`, `CSRF`, `Open Redirect`, `Clickjacking`, `Cache Deception / Poisoning`, `Hardcoded Credentials`, `Rate Limiting Anomaly / DoS`, `Recon / Scanner`, `Data Exfiltration`, `Configuration Issue`, `Unknown`

---

## 8. Pipeline Orchestration (`pipeline.py`)

```mermaid
sequenceDiagram
    participant CLI as CLI / Flask API
    participant P  as pipeline.py
    participant I  as ingestor.py
    participant S  as signature_engine.py
    participant D  as detector.py
    participant E  as ensemble.py
    participant C  as clusterer.py
    participant L  as llm.py
    participant X  as exporter.py

    CLI->>P: run_pipeline(input_file)
    P->>I: process_logs_from_file()
    I-->>P: df_logs (N rows)
    P->>I: build_features(df_logs)
    I-->>P: feat_ae, feat_tree (with URL features)
    P->>S: scan(df_logs)
    S-->>P: signature_mask, signature_hits
    P->>D: load_models()
    P->>E: run_ensemble(feat_ae, feat_tree, signature_mask, hits)
    E-->>P: df_res (is_anomaly, confidence_tier, fused_score, matched_signatures)
    P->>C: run_clustering(df_anom, feat_tree_anom)
    C-->>P: pca_df, clusters with dominant_signature
    P->>L: run_llm_analysis(clusters)
    L-->>P: clusters with attack_type, severity, classification_source
    P->>X: export_results(...)
    X-->>P: json_path, csv_path
    P-->>CLI: meta dict (timings, counts)
```

### Stage Timings (typical — 200k logs)
| Stage | Component | Time |
|---|---|---|
| 1 | Parse logs | ~2-3s |
| 2 | Feature engineering | ~5-8s |
| 3 | Signature scan | **< 5s** |
| 4 | ML ensemble (4 models) | ~10-20s |
| 5 | Tier classification | < 0.1s |
| 6 | HDBSCAN clustering | < 1s |
| 7 | LLM (parallel, 6 workers) | ~30-60s |
| 8 | Export | < 1s |
| **Total** | **End-to-end** | **~60s** |

---

## 9. Output Schema

### 9.1 Per-Anomaly JSON Fields

```json
{
  "row_index": 142,
  "cluster_id": 3,
  "fused_score": 0.81,
  "vote_count": 3,
  "is_critical": true,
  "confidence_tier": "confirmed",
  "matched_signatures": ["SQL Injection", "Path Traversal / LFI"],
  "attack_type": "SQL Injection",
  "severity": "High",
  "confidence": 0.92,
  "classification_source": "llm+signature",
  "model_scores": { "autoencoder": 0.82, "isolation_forest": 0.79 },
  "model_flags":  { "autoencoder": true,  "isolation_forest": true },
  "pca_x": 1.23,
  "pca_y": -0.45,
  "log": { "url_path": "/login", "query_string": "' OR 1=1--", ... }
}
```

### 9.2 Per-Cluster JSON Fields

```json
{
  "cluster_id": 3,
  "size": 12,
  "dominant_signature": "SQL Injection",
  "attack_type": "SQL Injection",
  "severity": "High",
  "confidence": 0.92,
  "classification_source": "llm+signature",
  "failure_rate": 0.08,
  "representative_logs": [
    {
      "url_path": "/login",
      "query_string": "' OR 1=1--",
      "matched_signatures": ["SQL Injection"],
      ...
    }
  ]
}
```

### 9.3 CSV Flat Columns
`row_index`, `cluster_id`, `fused_score`, `vote_count`, `is_critical`, `confidence_tier`, `matched_signatures` *(pipe-separated)*, `attack_type`, `severity`, `confidence`, `classification_source`, `model_scores.*`, `model_flags.*`, `pca_x`, `pca_y`, `log.*`

---

## 10. Flask API (`app.py` — Port 8000)

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Server health check |
| `POST` | `/analyze` | Upload file, run full pipeline, return results |
| `GET` | `/results` | Full cached result JSON |
| `GET` | `/results/summary` | Aggregated stats with tier + source breakdowns |
| `GET` | `/results/clusters` | All cluster objects |
| `GET` | `/results/anomalies` | Anomaly list; filter by `?severity=`, `?cluster=`, `?tier=` |
| `GET` | `/results/signatures` | Anomaly row indices grouped by signature category |

### `/results/summary` Response (v2.0)
```json
{
  "total_logs": 200000,
  "total_anomalies": 499,
  "signature_matches": 87,
  "n_clusters": 61,
  "duration_seconds": 52.4,
  "models_used": ["autoencoder", "isolation_forest", "ocsvm", "lof"],
  "timings": { "parse": 2.1, "features": 6.3, "signatures": 1.2, "detection": 14.8, "cluster": 0.4, "llm": 28.1 },
  "severity_breakdown":   { "High": 18, "Medium": 7, "Low": 36 },
  "attack_type_breakdown": { "Recon / Scanner": 26, "Broken Authentication": 18, "Unknown": 17 },
  "confidence_tier_breakdown": { "confirmed": 241, "ml_only": 152, "sig_only": 106 },
  "classification_source_breakdown": { "llm+signature": 44, "llm": 12, "signature_override": 5 }
}
```

### cURL Examples
```bash
# Analyze a file
curl -X POST http://localhost:8000/analyze -F "file=@data/newfile.csv"

# Get signature-matched anomalies by category
curl http://localhost:8000/results/signatures

# Get only confirmed anomalies (both ML + signature agree)
curl "http://localhost:8000/results/anomalies?tier=confirmed"

# Get only sig_only anomalies (caught by signatures, missed by ML)
curl "http://localhost:8000/results/anomalies?tier=sig_only"
```

---

## 11. Training (`train.py`)

Offline model training against a representative log file (e.g. `newfile.csv`):

```bash
python train.py --input data/newfile.csv
```

**Validation check** — before training, the script asserts that the new URL feature columns are present in `feat_ae`:
```
expected: url_length, url_depth, dotdot_count, sql_keyword_count, url_entropy
```

Models saved to `pipeline/models/`:
- `autoencoder.h5` + threshold
- `isolation_forest.pkl`
- `ocsvm.pkl`
- `lof.pkl`
- `scaler.pkl` (MinMaxScaler trained on all 19 numeric features)

> **Important:** Models must be **retrained** whenever `ingestor.py` feature columns change. The new URL features added in v2.0 required a full retrain.

---

## 12. Acceptance Criteria Status

| Requirement | Status |
|---|---|
| `../../../etc/passwd` detected even at status=200 | ✅ Signature engine catches it regardless of ML scores |
| `sleep(6)` or `OR 1=1` detected even if ML scores look normal | ✅ SQL Injection signature matches |
| LLM sees full URL including attack payload | ✅ Full URL in prompt: `url_path + query_string` |
| LLM overridden when confidence < 0.6 + signature exists | ✅ `signature_override` classification source |
| `/results/signatures` returns non-empty grouped response | ✅ Endpoint implemented |
| Signature engine < 5s for 200k rows | ✅ Vectorised — tested at ~1-2s |
| Total pipeline < 60s for 200k logs | ✅ Typical: ~52s |
| `confidence_tier` on every anomaly | ✅ `confirmed` / `ml_only` / `sig_only` |
| No breaking changes to output schema | ✅ All new fields are additive only |
