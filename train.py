import argparse
import pandas as pd
from pipeline.ingestor import build_features, process_logs_from_file
from pipeline.detector import AnomalyDetector

EXPECTED_URL_COLS = [
    "url_length", "url_depth", "dotdot_count",
    "sql_keyword_count", "url_entropy"
]


def run_train(input_csv):
    print(f"\n[train] Loading data from: {input_csv}")
    from pipeline.ingestor import process_logs_from_file
    df = process_logs_from_file(input_csv)
    print(f"[train] Loaded {len(df):,} rows.")

    # Fill defaults for any missing canonical columns
    for col, default in [
        ('status_code', 200),
        ('bytes_transferred', 0),
        ('response_time_ms', 0),
    ]:
        if col not in df.columns:
            df[col] = default

    for col, default in [
        ('http_method', 'GET'),
        ('url_path', ''),
        ('query_string', ''),
        ('user_agent', ''),
        ('source_ip', ''),
    ]:
        if col not in df.columns:
            df[col] = default

    print("[train] Building feature matrices (with URL security features)...")
    feat_ae, feat_tree, scaler = build_features(df, scaler=None, is_train=True)

    # Validate that URL features were produced
    missing = [c for c in EXPECTED_URL_COLS if c not in feat_ae.columns]
    if missing:
        raise RuntimeError(
            f"URL features missing from feat_ae: {missing}. "
            f"Check ingestor.py extract_url_features()."
        )
    print(f"[train] Feature shape: AE={feat_ae.shape}, Tree={feat_tree.shape}")

    detector = AnomalyDetector()
    detector.meta['scaler'] = scaler

    print("[train] Training Autoencoder...")
    detector.train_ae(feat_ae.values)

    print("[train] Training Isolation Forest...")
    detector.train_if(feat_tree.values)

    print("[train] Training One-Class SVM (subsampled to 5k)...")
    detector.train_ocsvm(feat_tree.values)

    print("[train] Training Local Outlier Factor...")
    detector.train_lof(feat_tree.values)

    print("[train] Saving models to pipeline/models/...")
    detector.save_models()
    print("[train] Done! All models saved.")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Log Anomaly Trainer")
    parser.add_argument('--input', required=True, help="Path to training CSV/log file")
    args = parser.parse_args()
    run_train(args.input)
