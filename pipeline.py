import argparse
import time
from datetime import datetime

from pipeline.ingestor import process_logs_from_file, build_features
from pipeline.detector import AnomalyDetector
from pipeline.signature_engine import scan as signature_scan
from pipeline.ensemble import run_ensemble
from pipeline.clusterer import run_clustering, extract_cluster_summaries
from pipeline.llm import run_llm_analysis
from pipeline.exporter import export_results


def run_pipeline(input_file, no_llm=False):
    print(f"\n[Stage 1/10] Starting Pipeline for: {input_file}")
    t0 = time.time()
    timings = {}

    # Stage 1 - Parse logs
    t = time.time()
    df_logs = process_logs_from_file(input_file)
    timings['parse'] = round(time.time() - t, 2)
    if df_logs.empty:
        print("Error: No logs parsed. Exiting pipeline.")
        return {}
    print(f"[Stage 1/10] [OK] Parsed {len(df_logs):,} logs in {timings['parse']}s")

    # Stage 2 - Load models + build ML feature matrices (incl. URL features)
    t = time.time()
    detector   = AnomalyDetector()
    detector.load_models()
    scaler_obj = detector.meta.get('scaler', None)
    feat_ae, feat_tree, scaler = build_features(df_logs, scaler=scaler_obj, is_train=False)
    timings['features'] = round(time.time() - t, 2)
    print(f"[Stage 2/10] [OK] Feature Engineering done in {timings['features']}s | "
          f"feat_ae={feat_ae.shape}, feat_tree={feat_tree.shape}")

    # Stage 3 - Deterministic Signature Scan
    t = time.time()
    signature_mask, signature_hits = signature_scan(df_logs)
    timings['signatures'] = round(time.time() - t, 2)
    sig_count = int(signature_mask.sum())
    print(f"[Stage 3/10] [OK] Signatures {timings['signatures']}s | {sig_count:,} signature matches")

    # Stage 4 - ML Detection (4 models)
    t = time.time()
    df_res, loaded_models = run_ensemble(
        detector, feat_ae, feat_tree,
        signature_mask=signature_mask,
        signature_hits=signature_hits
    )
    timings['detection'] = round(time.time() - t, 2)
    df_anom = df_res[df_res['is_anomaly']]
    print(f"[Stage 4/10] [OK] ML Ensemble {timings['detection']}s | "
          f"Models: {loaded_models} | Anomalies: {len(df_anom):,}")

    # Stage 5 - Confidence tier breakdown
    tier_counts = df_anom['confidence_tier'].value_counts().to_dict()
    print(f"[Stage 5/10] [OK] Confidence tiers: {tier_counts}")

    # Stage 6 - Clustering (HDBSCAN on anomaly rows using URL features)
    t = time.time()
    feat_tree_anom = feat_tree.loc[df_anom.index]
    pca_df_anom    = run_clustering(df_anom, feat_tree_anom)
    clusters       = extract_cluster_summaries(df_anom, pca_df_anom, df_logs)
    timings['cluster'] = round(time.time() - t, 2)
    print(f"[Stage 6/10] [OK] Clustered {timings['cluster']}s | {len(clusters)} clusters")

    # Stage 7 - LLM Classification
    t = time.time()
    if not no_llm and len(clusters) > 0:
        print("[Stage 7/10]      Dispatching to Azure OpenAI in parallel...")
        clusters = run_llm_analysis(clusters)
        timings['llm'] = round(time.time() - t, 2)
        print(f"[Stage 7/10] [OK] LLM done {timings['llm']}s")
    else:
        timings['llm'] = 0.0
        print("[Stage 7/10]      LLM skipped.")

    # Stage 8 - Export
    t1 = time.time()
    meta = {
        "source_file":       input_file,
        "run_timestamp":     datetime.utcnow().isoformat() + "Z",
        "duration_seconds":  round(t1 - t0, 3),
        "total_logs":        len(df_logs),
        "total_anomalies":   len(df_anom),
        "signature_matches": sig_count,
        "n_clusters":        len(clusters),
        "models_used":       loaded_models,
        "timings":           timings,
    }

    print("[Stage 8/10]      Exporting to output/...")
    json_path, csv_path = export_results(meta, clusters, df_anom, df_logs, pca_df_anom, loaded_models)

    print(f"\n=== PIPELINE FINISHED IN {meta['duration_seconds']}s ===")
    print(f"Logs: {meta['total_logs']:,} | Anomalies: {meta['total_anomalies']:,} | "
          f"Sig matches: {sig_count:,} | Clusters: {meta['n_clusters']}")
    print(f"JSON: {json_path}")
    print(f"CSV:  {csv_path}")
    return meta


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Log Anomaly Pipeline")
    parser.add_argument('--input',  required=True, help="Path to log file")
    parser.add_argument('--no-llm', action='store_true', help="Disable LLM evaluation")
    args = parser.parse_args()
    run_pipeline(args.input, args.no_llm)
