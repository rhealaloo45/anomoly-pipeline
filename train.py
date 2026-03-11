import argparse
import pandas as pd
from pipeline.ingestor import build_features
from pipeline.detector import AnomalyDetector

def map_csv_columns(df):
    col_map = {}
    for c in df.columns:
        cl = c.lower()
        if 'status' in cl: col_map[c] = 'status_code'
        elif 'byte' in cl: col_map[c] = 'bytes_transferred'
        elif 'time' in cl or 'resp' in cl: col_map[c] = 'response_time_ms'
        elif 'method' in cl: col_map[c] = 'http_method'
        elif 'query' in cl: col_map[c] = 'query_string'
        elif 'path' in cl or 'url' in cl: col_map[c] = 'url_path'
        elif 'ip' in cl and ('src' in cl or 'source' in cl): col_map[c] = 'source_ip'
        
    return df.rename(columns=col_map)

def run_train(input_csv):
    print(f"Loading data from {input_csv}...")
    
    df = None
    print("Reading file directly with log_parser to avoid pandas C-engine crashes...")
    from pipeline.ingestor import process_logs_from_file
    df = process_logs_from_file(input_csv)
    
    print(f"Loaded {len(df)} rows.")
    
    for col in ['status_code', 'bytes_transferred', 'response_time_ms']:
        if col not in df.columns:
            df[col] = 200 if col == 'status_code' else 0
            
    for col in ['http_method', 'url_path', 'query_string', 'source_ip']:
        if col not in df.columns:
            df[col] = ''
            if col == 'http_method':
                df[col] = 'GET'
                
    detector = AnomalyDetector()
    
    print("Building features...")
    feat_ae, feat_tree, scaler = build_features(df, scaler=None, is_train=True)
    detector.meta['scaler'] = scaler
    
    print("Training Autoencoder...")
    detector.train_ae(feat_ae.values)
    
    print("Training Isolation Forest...")
    detector.train_if(feat_tree.values)
    
    print("Training One-Class SVM...")
    detector.train_ocsvm(feat_tree.values)
    
    print("Training Local Outlier Factor...")
    detector.train_lof(feat_tree.values)
    
    print("Saving models...")
    detector.save_models()
    print("Done!")

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Log Anomaly Trainer")
    parser.add_argument('--input', required=True, help="Path to training CSV file")
    args = parser.parse_args()
    
    run_train(args.input)
