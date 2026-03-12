import os
import json
from concurrent.futures import ThreadPoolExecutor
from openai import OpenAI
from .config import LLM_CONFIDENCE_OVERRIDE_THRESHOLD

TAXONOMY = [
    "SQL Injection", "Cross-Site Scripting (XSS)", "Path Traversal / LFI",
    "OS Command Injection", "Remote Code Execution (RCE)", "SSTI", "SSRF",
    "Insecure Deserialization", "Broken Authentication", "Sensitive Information Disclosure",
    "IDOR", "CSRF", "Open Redirect", "Clickjacking", "Cache Deception / Poisoning",
    "Hardcoded Credentials", "Rate Limiting Anomaly / DoS", "Recon / Scanner",
    "Data Exfiltration", "Configuration Issue", "Unknown"
]

AZURE_ENDPOINT = "https://rhea-mm1vfuyh-eastus2.cognitiveservices.azure.com/openai/v1/"
LLM_REPRESENTATIVE_LOGS = 5


def _build_prompt(cluster_summary: dict) -> str:
    dominant_sig = cluster_summary.get('dominant_signature', '') or 'None — ML-detected anomaly'

    prompt = f"""You are an expert security analyst. Analyze these aggregated HTTP server logs for a single anomaly cluster.

Cluster Stats:
- Size: {cluster_summary['size']}
- Top Methods: {cluster_summary['top_methods']}
- Top IPs: {cluster_summary['top_source_ips']}
- Failure Rate (4xx/5xx): {cluster_summary['failure_rate']:.2f}
- Mean Fused Anomaly Score: {cluster_summary['mean_fused_score']:.3f}
- Dominant signature match: {dominant_sig}

Representative Logs (max {LLM_REPRESENTATIVE_LOGS}):
"""
    for i, log in enumerate(cluster_summary['representative_logs'][:LLM_REPRESENTATIVE_LOGS], 1):
        qs = log.get('query_string', '') or ''
        full_url = log.get('url_path', '-') + ('?' + qs if qs else '')
        sigs     = log.get('matched_signatures', [])
        prompt += f"""
  Log {i}:
    Method      : {log.get('http_method', '-')}
    Full URL    : {full_url}
    Status      : {log.get('status_code', '-')}
    Bytes       : {log.get('bytes_transferred', '-')}
    Response ms : {log.get('response_time_ms', '-')}
    User-Agent  : {log.get('user_agent', '-')}
    Source IP   : {log.get('source_ip', '-')}
    Signatures  : {", ".join(sigs) if sigs else "None detected"}
"""

    prompt += f"""
Think step by step, then output a final JSON object matching this schema exactly.
Taxonomy for attack_type must be EXACTLY one of: {json.dumps(TAXONOMY)}.
If you are unsure, use "Unknown".

Important: If "Signatures" shows a matched pattern for any log, that is a high-confidence
indicator of the attack type. The full URL is the most important field — look for attack
payloads in the path and query string directly. Do not rely solely on status codes or
response times to classify the attack.

Output JSON format:
{{
  "attack_type": "string from taxonomy",
  "severity": "Critical|High|Medium|Low",
  "confidence": 0.95,
  "reasoning": "2-4 sentences explaining the attack vector based on url_path and query_string.",
  "common_pattern": "One line summarizing the common signature."
}}"""
    return prompt


def analyze_cluster(cluster_summary: dict) -> dict:
    if cluster_summary['size'] < 2:
        return {
            'cluster_id':            cluster_summary['cluster_id'],
            'attack_type':           "Unknown",
            'severity':              "Low",
            'confidence':            0.0,
            'reasoning':             "Cluster too small for LLM analysis.",
            'common_pattern':        "N/A",
            'classification_source': "none",
        }

    client = OpenAI(
        base_url=AZURE_ENDPOINT,
        api_key=os.environ.get("OPENAI_API_KEY")
    )

    prompt = _build_prompt(cluster_summary)

    try:
        response = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            response_format={"type": "json_object"}
        )
        result = json.loads(response.choices[0].message.content)

        if result.get("attack_type") not in TAXONOMY:
            result["attack_type"] = "Unknown"

        result['cluster_id'] = cluster_summary['cluster_id']

        # Confidence fallback: if LLM is uncertain but a signature matched, trust signature
        confidence      = float(result.get('confidence', 0.0))
        dominant_sig    = cluster_summary.get('dominant_signature', '')
        if confidence < LLM_CONFIDENCE_OVERRIDE_THRESHOLD and dominant_sig:
            result['attack_type']  = dominant_sig
            result['confidence']   = 0.85
            result['reasoning']    = (result.get('reasoning', '') +
                f" [Note: LLM confidence was low ({confidence:.2f}). "
                f"Classification overridden by signature match: '{dominant_sig}'.]")
            result['classification_source'] = "signature_override"
        else:
            result['classification_source'] = "llm+signature" if dominant_sig else "llm"

        return result

    except Exception as e:
        return {
            'cluster_id':            cluster_summary['cluster_id'],
            'attack_type':           "Unknown",
            'severity':              "Unknown",
            'confidence':            0.0,
            'reasoning':             f"LLM analysis failed: {str(e)}",
            'common_pattern':        "Error",
            'classification_source': "error",
        }


def run_llm_analysis(clusters: list) -> list:
    if not os.environ.get("OPENAI_API_KEY"):
        for c in clusters:
            c.update({
                'attack_type':           "Unknown",
                'severity':              "Unknown",
                'confidence':            0.0,
                'reasoning':             "LLM skipped: No OPENAI_API_KEY",
                'common_pattern':        "N/A",
                'classification_source': "none",
            })
        return clusters

    results = {}
    with ThreadPoolExecutor(max_workers=6) as executor:
        futures = {executor.submit(analyze_cluster, c): c for c in clusters}
        for future in futures:
            res = future.result()
            results[res['cluster_id']] = res

    for c in clusters:
        cid = c['cluster_id']
        if cid in results:
            c.update(results[cid])

    return clusters
