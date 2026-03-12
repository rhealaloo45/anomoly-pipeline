import os
import json
import time

import pandas as pd
from .config import OUTPUT_DIR


def export_results(meta, clusters, df_anom, df_logs, pca_df_anom, loaded_models):
    anomalies  = []
    logs_dict  = df_logs.to_dict(orient='index')
    cluster_map = {c['cluster_id']: c for c in clusters}

    for idx, row in df_anom.iterrows():
        cid      = int(pca_df_anom.at[idx, 'cluster_id']) if not pca_df_anom.empty else -1
        c_mapped = cluster_map.get(cid, {})

        matched_sigs = row.get('matched_signatures', [])
        if not isinstance(matched_sigs, list):
            matched_sigs = list(matched_sigs) if matched_sigs else []

        anom_item = {
            "row_index":              int(idx),
            "cluster_id":             cid,
            "fused_score":            float(row['fused_score']),
            "vote_count":             int(row['vote_count']),
            "is_critical":            bool(row.get('is_critical', False)),
            "confidence_tier":        str(row.get('confidence_tier', 'ml_only')),
            "matched_signatures":     matched_sigs,
            "attack_type":            c_mapped.get("attack_type", "Unknown"),
            "severity":               c_mapped.get("severity", "Unknown"),
            "confidence":             float(c_mapped.get("confidence", 0.0)),
            "classification_source":  c_mapped.get("classification_source", "none"),
            "model_scores":           {m: float(row.get(f"score_{m}", 0.0)) for m in loaded_models},
            "model_flags":            {m: bool(row.get(f"flag_{m}",  False)) for m in loaded_models},
            "pca_x":  float(pca_df_anom.at[idx, 'pca_x']) if not pca_df_anom.empty else 0.0,
            "pca_y":  float(pca_df_anom.at[idx, 'pca_y']) if not pca_df_anom.empty else 0.0,
            "log":    logs_dict.get(idx, {}),
        }
        anomalies.append(anom_item)

    # Enrich clusters with classification_source + dominant_signature (already set by clusterer)
    for c in clusters:
        if 'classification_source' not in c:
            c['classification_source'] = 'none'
        if 'dominant_signature' not in c:
            c['dominant_signature'] = ''

    out_json = {
        "meta":      meta,
        "clusters":  clusters,
        "anomalies": anomalies,
        "status":    "success",
    }

    # -----------------------------------------------------------------------
    # Write JSON
    # -----------------------------------------------------------------------
    json_path = os.path.join(OUTPUT_DIR, 'results.json')
    try:
        with open(json_path, 'w') as f:
            json.dump(out_json, f, indent=2)
    except PermissionError:
        json_path = os.path.join(OUTPUT_DIR, f'results_{int(time.time())}.json')
        with open(json_path, 'w') as f:
            json.dump(out_json, f, indent=2)

    # -----------------------------------------------------------------------
    # Write CSV — flatten nested dicts
    # -----------------------------------------------------------------------
    flat_anomalies = []
    for a in anomalies:
        flat = {}
        for k, v in a.items():
            if isinstance(v, dict):
                for k2, v2 in v.items():
                    flat[f"{k}.{k2}"] = v2
            elif isinstance(v, list):
                flat[k] = "|".join(str(x) for x in v)  # pipe-separate lists
            else:
                flat[k] = v
        flat_anomalies.append(flat)

    df_csv   = pd.DataFrame(flat_anomalies)
    csv_path = os.path.join(OUTPUT_DIR, 'results.csv')
    try:
        if not df_csv.empty:
            df_csv.to_csv(csv_path, index=False)
        else:
            pd.DataFrame().to_csv(csv_path, index=False)
    except PermissionError:
        csv_path = os.path.join(OUTPUT_DIR, f'results_{int(time.time())}.csv')
        if not df_csv.empty:
            df_csv.to_csv(csv_path, index=False)

    # Cache for /results endpoint
    try:
        with open(os.path.join(OUTPUT_DIR, 'results_cache.json'), 'w') as f:
            json.dump(out_json, f)
    except Exception:
        pass

    return json_path, csv_path
