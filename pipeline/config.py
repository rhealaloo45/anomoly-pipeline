import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, "models")
DATA_DIR = os.path.join(BASE_DIR, "data")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")

# Ensure dirs exist
os.makedirs(MODELS_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

ANOMALY_RATE = 0.015
TRAIN_SUBSAMPLE_MAX = 5000
IF_CONTAMINATION = 0.01
OCSVM_NU = 0.01
LOF_CONTAMINATION = 0.01
HDBSCAN_MIN_CLUSTER_SIZE = 2
HDBSCAN_MIN_SAMPLES = 1

EXPECTED_HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS', 'CONNECT', 'TRACE', 'UNKNOWN']

SUSPICIOUS_PATTERNS = [
    '../', 'etc/passwd', 'sleep(', 'select(', 'union', '<script', 'onerror=',
    'exec(', 'cmd=', '127.0.0.1', 'file=', '%2e%2e', '%2f'
]

# ---------------------------------------------------------------------------
# Signature engine thresholds
# ---------------------------------------------------------------------------
SIGNATURE_SCORE_FLOOR     = 0.6    # minimum fused_score for sig-matched rows
CONFIRMED_SCORE_FLOOR     = 0.75   # minimum fused_score when both ML + sig agree
LLM_CONFIDENCE_OVERRIDE_THRESHOLD = 0.6  # below this, dominant signature overrides LLM

# ---------------------------------------------------------------------------
# Clustering feature columns (ordered, subset used where cols exist in df)
# ---------------------------------------------------------------------------
CLUSTER_FEATURE_COLS = [
    "status_code", "bytes_transferred_log1p", "response_time_ms_log1p", "http_method_enc",
    # URL features that group similar attack types together
    "url_entropy", "dotdot_count", "sql_keyword_count",
    "special_char_score", "pct_encoded_count", "query_length",
    "double_encoded", "sensitive_extension",
]
