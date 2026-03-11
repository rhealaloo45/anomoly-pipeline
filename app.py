import os
import json
import argparse
from flask import Flask, request, jsonify
from werkzeug.utils import secure_filename
from pipeline.config import OUTPUT_DIR, DATA_DIR

import importlib.util
spec = importlib.util.spec_from_file_location("pipeline_cli", os.path.join(os.path.dirname(__file__), "pipeline.py"))
pipeline_cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pipeline_cli)
run_pipeline = pipeline_cli.run_pipeline
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = DATA_DIR
CACHE_FILE = os.path.join(OUTPUT_DIR, 'results_cache.json')

def get_cached_results():
    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, 'r') as f:
            return json.load(f)
    return None

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})

@app.route('/analyze', methods=['POST'])
def analyze():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
        
    no_llm = request.form.get('no_llm', '0') == '1' or request.args.get('no_llm', '0') == '1'
    
    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    file.save(filepath)
    
    try:
        run_pipeline(filepath, no_llm=no_llm)
        res = get_cached_results()
        if res:
            return jsonify(res)
        else:
            return jsonify({"error": "Pipeline failed to produce results"}), 500
    except Exception as e:
        import traceback
        return jsonify({"error": str(e), "traceback": traceback.format_exc()}), 500

@app.route('/results', methods=['GET'])
def results():
    res = get_cached_results()
    if res:
        return jsonify(res)
    return jsonify({"error": "No results found"}), 404

@app.route('/results/summary', methods=['GET'])
def results_summary():
    res = get_cached_results()
    if not res:
        return jsonify({"error": "No results found"}), 404
        
    meta = res['meta']
    clusters = res.get('clusters', [])
    
    severity_counts = {}
    attack_counts = {}
    
    for c in clusters:
        sev = c.get('severity', 'Unknown')
        attack = c.get('attack_type', 'Unknown')
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
        attack_counts[attack] = attack_counts.get(attack, 0) + 1
        
    summary = {
        "duration_seconds": meta.get("duration_seconds", 0),
        "total_logs": meta.get("total_logs", 0),
        "total_anomalies": meta.get("total_anomalies", 0),
        "n_clusters": meta.get("n_clusters", 0),
        "severity_breakdown": severity_counts,
        "attack_type_breakdown": attack_counts
    }
    return jsonify(summary)

@app.route('/results/clusters', methods=['GET'])
def results_clusters():
    res = get_cached_results()
    if not res:
        return jsonify({"error": "No results found"}), 404
    return jsonify(res.get('clusters', []))

@app.route('/results/anomalies', methods=['GET'])
def results_anomalies():
    res = get_cached_results()
    if not res:
        return jsonify({"error": "No results found"}), 404
        
    severity = request.args.get('severity')
    cluster = request.args.get('cluster')
    limit = request.args.get('limit', 100, type=int)
    
    anomalies = res.get('anomalies', [])
    
    if severity:
        anomalies = [a for a in anomalies if a.get('severity') == severity]
    if cluster is not None:
        anomalies = [a for a in anomalies if str(a.get('cluster_id')) == str(cluster)]
        
    return jsonify(anomalies[:limit])

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description="Log Anomaly Pipeline API")
    parser.add_argument('--no-llm', action='store_true', help="Disable LLM evaluation on startup")
    parser.add_argument('--port', type=int, default=5000, help="Port to run Flask on")
    args = parser.parse_args()
    app.run(host='0.0.0.0', port=args.port, debug=False)
