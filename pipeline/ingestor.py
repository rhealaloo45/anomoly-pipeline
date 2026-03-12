import math
import re
from collections import Counter

import numpy as np
import pandas as pd

from .log_parser import parse_log_line
from .config import EXPECTED_HTTP_METHODS, SUSPICIOUS_PATTERNS

# Pre-compile suspicious pattern regex once
_SUSP_RE = re.compile(
    '(?i)' + '|'.join(re.escape(p) for p in SUSPICIOUS_PATTERNS)
)

# Pre-compile SQL keyword regex
_SQL_KW_RE = re.compile(
    r'\b(select|union|insert|update|delete|drop)\b', re.IGNORECASE
)

# Sensitive extensions
_SENS_EXT_RE = re.compile(
    r'\.(php|asp|aspx|jsp|cgi|pl|py|rb|sh|bash|env|git|sql|bak|backup|zip)$',
    re.IGNORECASE
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    total  = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def process_logs_from_file(filepath):
    parsed = []
    with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if not line.strip():
                continue
            rec = parse_log_line(line)
            if rec:
                parsed.append(rec)
    return pd.DataFrame(parsed)


def extract_url_features(df_feat: pd.DataFrame, raw_df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute security-relevant URL features and append to df_feat.
    All numeric operations are vectorised using pandas/numpy.
    Shannon entropy uses .apply (unavoidable for char-level computation).
    """
    url   = raw_df['url_path'].fillna('')
    query = raw_df['query_string'].fillna('')
    full  = url + '?' + query

    # Basic numeric features — fully vectorised
    df_feat['url_length']          = (url.str.len() + query.str.len()).astype(np.float32)
    df_feat['url_depth']           = url.str.count('/').astype(np.float32)
    df_feat['query_length']        = query.str.len().astype(np.float32)
    df_feat['param_count']         = (
        full.str.contains('?', regex=False).astype(int) *
        (full.str.count('&') + 1)
    ).astype(np.float32)
    df_feat['pct_encoded_count']   = full.str.count('%').astype(np.float32)
    df_feat['double_encoded']      = full.str.contains('%25|%2525', regex=True, na=False).astype(np.float32)

    # Shannon entropy via apply (string-level, cannot avoid)
    df_feat['url_entropy']         = full.apply(shannon_entropy).astype(np.float32)
    df_feat['query_entropy']       = query.apply(shannon_entropy).astype(np.float32)

    # Traversal counts — decode first
    from urllib.parse import unquote
    decoded = full.apply(lambda s: unquote(unquote(s)).lower() if s else '')
    df_feat['dotdot_count']        = decoded.str.count(r'\.\.').astype(np.float32)

    # Ratio
    df_feat['slash_ratio']         = (
        df_feat['url_depth'] / df_feat['url_length'].clip(lower=1)
    ).astype(np.float32)

    # SQL keyword count — vectorised via str.findall
    df_feat['sql_keyword_count']   = full.str.findall(
        r'\b(select|union|insert|update|delete|drop)\b', flags=re.IGNORECASE
    ).str.len().astype(np.float32)

    # Quote counts (raw + URL-encoded)
    df_feat['single_quote_count']  = (
        full.str.count("'") + full.str.count('%27')
    ).astype(np.float32)

    # Special char score
    _SPECIAL = r'[<>()\[\]{};|`$]'
    df_feat['special_char_score']  = full.str.count(_SPECIAL).astype(np.float32)

    # Sensitive extension flag
    df_feat['sensitive_extension'] = url.str.contains(
        _SENS_EXT_RE, regex=True, na=False
    ).astype(np.float32)

    # has_suspicious_pattern (existing logic, retained for backwards compat)
    df_feat['has_suspicious_pattern'] = full.str.contains(
        _SUSP_RE, regex=True, na=False
    ).astype(np.float32)

    return df_feat


def build_features(df, scaler=None, is_train=False):
    df_feat = pd.DataFrame(index=df.index)

    df_feat['status_code']              = df['status_code'].astype(float)
    df_feat['bytes_transferred_log1p']  = np.log1p(df['bytes_transferred'].astype(float).fillna(0))
    df_feat['response_time_ms_log1p']   = np.log1p(df['response_time_ms'].astype(float).fillna(0))

    # Path entropy (existing)
    df_feat['path_entropy'] = df['url_path'].fillna('').apply(shannon_entropy)

    # Append all URL security features
    df_feat = extract_url_features(df_feat, df)

    numeric_cols = [
        'status_code', 'bytes_transferred_log1p', 'response_time_ms_log1p',
        'path_entropy', 'url_length', 'url_depth', 'query_length', 'param_count',
        'pct_encoded_count', 'double_encoded', 'url_entropy', 'query_entropy',
        'dotdot_count', 'slash_ratio', 'sql_keyword_count', 'single_quote_count',
        'special_char_score', 'sensitive_extension', 'has_suspicious_pattern',
    ]

    if is_train:
        from sklearn.preprocessing import MinMaxScaler
        scaler = MinMaxScaler()
        df_feat[numeric_cols] = scaler.fit_transform(df_feat[numeric_cols])
    else:
        df_feat[numeric_cols] = scaler.transform(df_feat[numeric_cols])

    # One-Hot Encoding for Autoencoder
    feat_ae = df_feat.copy()
    for method in EXPECTED_HTTP_METHODS:
        feat_ae[f'method_{method}'] = 0.0

    method_s = df['http_method'].fillna('UNKNOWN').str.upper()
    method_s = method_s.where(method_s.isin(EXPECTED_HTTP_METHODS), 'UNKNOWN')

    dummies = pd.get_dummies(method_s, prefix='method')
    for col in dummies.columns:
        if col in feat_ae.columns:
            feat_ae[col] = dummies[col].astype(float)

    # Label encoding for Trees
    feat_tree = df_feat.copy()
    method_map = {m: i for i, m in enumerate(EXPECTED_HTTP_METHODS)}
    feat_tree['http_method_enc'] = method_s.map(method_map).fillna(len(EXPECTED_HTTP_METHODS)).astype(float)

    feat_ae   = feat_ae.astype(np.float32)
    feat_tree = feat_tree.astype(np.float32)

    return feat_ae, feat_tree, scaler
