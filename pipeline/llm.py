import os
import json
from concurrent.futures import ThreadPoolExecutor
from openai import OpenAI

TAXONOMY = [
    "SQL Injection", "Cross-Site Scripting (XSS)", "Path Traversal / LFI",
    "OS Command Injection", "Remote Code Execution (RCE)", "SSTI", "SSRF",
    "Insecure Deserialization", "Broken Authentication", "Sensitive Information Disclosure",
    "IDOR", "CSRF", "Open Redirect", "Clickjacking", "Cache Deception / Poisoning",
    "Hardcoded Credentials", "Rate Limiting Anomaly / DoS", "Recon / Scanner",
    "Data Exfiltration", "Configuration Issue", "Unknown"
]

def analyze_cluster(cluster_summary):
    if cluster_summary['size'] < 2:
        return {
            'cluster_id': cluster_summary['cluster_id'],
            'attack_type': "Unknown",
            'severity': "Low",
            'confidence': 0.0,
            'reasoning': "Cluster too small for LLM analysis.",
            'common_pattern': "N/A"
        }

    endpoint = "https://rhea-mm1vfuyh-eastus2.cognitiveservices.azure.com/openai/v1/"
    client = OpenAI(
            base_url=f"{endpoint}",
            api_key=os.environ.get("OPENAI_API_KEY")) 

    
    rep_logs_text = []
    for log in cluster_summary['representative_logs']:
        rep_logs_text.append(
            f"Method: {log.get('http_method')}, "
            f"URL Path: {log.get('url_path')}, "
            f"Query String: {log.get('query_string')}, "
            f"Status: {log.get('status_code')}, "
            f"User Agent: {log.get('user_agent')}"
        )
        
    prompt = f"""You are an expert security analyst. Analyze these aggregated HTTP server logs for a single anomaly cluster.

Cluster Stats:
- Size: {cluster_summary['size']}
- Top Methods: {cluster_summary['top_methods']}
- Top IPs: {cluster_summary['top_source_ips']}
- Failure Rate (4xx/5xx): {cluster_summary['failure_rate']:.2f}

Representative Logs (max 5):
{chr(10).join(rep_logs_text)}

Think step by step, then output a final JSON object matching this schema exactly.
Taxonomy for attack_type must be EXACTLY one of: {json.dumps(TAXONOMY)}.
If you are unsure, use "Unknown".

Output JSON format:
{{
  "attack_type": "string from taxonomy",
  "severity": "Critical|High|Medium|Low",
  "confidence": 0.0,
  "reasoning": "2-4 sentences explaining the attack vector based on url_path and query_string.",
  "common_pattern": "One line summarizing the common signature."
}}"""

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
        return result
    except Exception as e:
        return {
            'cluster_id': cluster_summary['cluster_id'],
            'attack_type': "Unknown",
            'severity': "Unknown",
            'confidence': 0.0,
            'reasoning': f"LLM analysis failed: {str(e)}",
            'common_pattern': "Error"
        }

def run_llm_analysis(clusters):
    if not os.environ.get("OPENAI_API_KEY"):
        for c in clusters:
            c.update({
                'attack_type': "Unknown",
                'severity': "Unknown",
                'confidence': 0.0,
                'reasoning': "LLM skipped: No OPENAI_API_KEY",
                'common_pattern': "N/A"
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
