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
