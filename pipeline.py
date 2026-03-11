import argparse
import time
from datetime import datetime
from pipeline.ingestor import process_logs_from_file, build_features
from pipeline.detector import AnomalyDetector
from pipeline.ensemble import run_ensemble
from pipeline.clusterer import run_clustering, extract_cluster_summaries
from pipeline.llm import run_llm_analysis
from pipeline.exporter import export_results

def run_pipeline(input_file, no_llm=False):
    print(f"\n[1/8] Starting Pipeline Execution for file: {input_file}")
    t0 = time.time()
    
    print("[2/8] Parsing logs...")
    df_logs = process_logs_from_file(input_file)
    if df_logs.empty:
        print("Error: No logs parsed. Exiting pipeline.")
        return {}
    print(f"      Parsed {len(df_logs)} logs successfully.")
        
    print("[3/8] Loading Machine Learning models...")
    detector = AnomalyDetector()
    detector.load_models()
    
    scaler_obj = detector.meta.get('scaler', None)
    
    print("[4/8] Building Feature Engineering matrices (Autoencoder + Trees)...")
    feat_ae, feat_tree, scaler = build_features(df_logs, scaler=scaler_obj, is_train=False)
    
    print("[5/8] Running highly optimized 4-Model Ensemble detector...")
    df_res, loaded_models = run_ensemble(detector, feat_ae, feat_tree)
    
    df_anom = df_res[df_res['is_anomaly']]
    feat_tree_anom = feat_tree.loc[df_anom.index]
    print(f"      Detected {len(df_anom)} anomalies using models: {loaded_models}")
    
    print("[6/8] Clustering anomalies using HDBSCAN...")
    pca_df_anom = run_clustering(df_anom, feat_tree_anom)
    
    clusters = extract_cluster_summaries(df_anom, pca_df_anom, df_logs)
    print(f"      Formed {len(clusters)} clusters representing unique threat vectors.")
    
    if not no_llm and len(clusters) > 0:
        print("[7/8] Submitting clusters to Azure OpenAI for Threat Classification via Parallel Dispatch...")
        clusters = run_llm_analysis(clusters)
        print("      LLM classification completed successfully.")
    else:
        print("[7/8] Skipping LLM classification phase...")
        
    t1 = time.time()
    
    meta = {
        "source_file": input_file,
        "run_timestamp": datetime.utcnow().isoformat() + "Z",
        "duration_seconds": round(t1 - t0, 3),
        "total_logs": len(df_logs),
        "total_anomalies": len(df_anom),
        "n_clusters": len(clusters),
        "models_used": loaded_models
    }
    
    print("[8/8] Exporting results to output directory...")
    json_path, csv_path = export_results(meta, clusters, df_anom, df_logs, pca_df_anom, loaded_models)
    
    print(f"\n=== PIPELINE FINISHED IN {meta['duration_seconds']}s ===")
    print(f"Total Logs: {meta['total_logs']} | Anomalies: {meta['total_anomalies']} | Clusters: {meta['n_clusters']}")
    print(f"JSON Saved: {json_path}")
    print(f"CSV Saved: {csv_path}")
    
    return meta

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Log Anomaly Pipeline")
    parser.add_argument('--input', required=True, help="Path to log file")
    parser.add_argument('--no-llm', action='store_true', help="Disable LLM evaluation")
    # need to accept --no-llm or --no-llm=1 maybe?
    args = parser.parse_args()
    
    run_pipeline(args.input, args.no_llm)
