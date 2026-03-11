import os
import json
import joblib
import numpy as np
import pandas as pd
from .log_parser import parse_log_line
from .config import EXPECTED_HTTP_METHODS, SUSPICIOUS_PATTERNS

def calc_entropy(s):
    if not s:
        return 0.0
    p = np.unique(list(s), return_counts=True)[1] / len(s)
    return -np.sum(p * np.log2(p))

def process_logs_from_file(filepath):
    parsed = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for i, line in enumerate(f):
            if not line.strip():
                continue
            rec = parse_log_line(line)
            if rec:
                parsed.append(rec)
            else:
                pass # Parse errors are dropped as per specs
    return pd.DataFrame(parsed)

def build_features(df, scaler=None, is_train=False):
    df_feat = pd.DataFrame(index=df.index)
    
    df_feat['status_code'] = df['status_code'].astype(float)
    df_feat['bytes_transferred_log1p'] = np.log1p(df['bytes_transferred'].astype(float).fillna(0))
    df_feat['response_time_ms_log1p'] = np.log1p(df['response_time_ms'].astype(float).fillna(0))
    
    df_feat['url_depth'] = df['url_path'].fillna('').str.count('/')
    df_feat['query_length'] = df['query_string'].fillna('').str.len()
    
    pattern = '|'.join([p for p in SUSPICIOUS_PATTERNS])
    # SUSPICIOUS_PATTERNS regex needs to be careful with escaping where not needed, 
    # but we can just use simple contains without regex if we iterate, or regex=True with escaped
    # Some patterns have '(', '%2f', etc.
    import re
    escaped_patterns = [re.escape(p) for p in SUSPICIOUS_PATTERNS]
    regex_pattern = '(?i)' + '|'.join(escaped_patterns)
    
    # fast string matching
    combined_url = df['url_path'].fillna('') + '?' + df['query_string'].fillna('')
    df_feat['has_suspicious_pattern'] = combined_url.str.contains(regex_pattern, regex=True).astype(int)
    
    df_feat['path_entropy'] = df['url_path'].fillna('').apply(calc_entropy)

    numeric_cols = ['status_code', 'bytes_transferred_log1p', 'response_time_ms_log1p', 
                    'url_depth', 'query_length', 'path_entropy']
                    
    if is_train:
        from sklearn.preprocessing import MinMaxScaler
        scaler = MinMaxScaler()
        df_feat[numeric_cols] = scaler.fit_transform(df_feat[numeric_cols])
    else:
        df_feat[numeric_cols] = scaler.transform(df_feat[numeric_cols])

    df_feat['has_suspicious_pattern'] = df_feat['has_suspicious_pattern'].astype(float)
    
    # One-Hot Encoding for Autoencoder
    # Pre-allocate all expected methods to 0
    feat_ae = df_feat.copy()
    for method in EXPECTED_HTTP_METHODS:
        feat_ae[f'method_{method}'] = 0.0
        
    # Set 1 for the matching method
    method_s = df['http_method'].fillna('UNKNOWN').str.upper()
    method_s = method_s.where(method_s.isin(EXPECTED_HTTP_METHODS), 'UNKNOWN')
    
    # Vectorized OHE update
    dummies = pd.get_dummies(method_s, prefix='method')
    # assign dummies to feat_ae
    for col in dummies.columns:
        if col in feat_ae.columns:
            feat_ae[col] = dummies[col].astype(float)
            
    # Label encoding for Trees
    feat_tree = df_feat.copy()
    method_map = {m: i for i, m in enumerate(EXPECTED_HTTP_METHODS)}
    feat_tree['http_method_enc'] = method_s.map(method_map).astype(float)
    
    # Ensure float32 for faster tf inference
    feat_ae = feat_ae.astype(np.float32)
    feat_tree = feat_tree.astype(np.float32)
    
    return feat_ae, feat_tree, scaler
