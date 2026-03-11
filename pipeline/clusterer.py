import numpy as np
import pandas as pd
from hdbscan import HDBSCAN
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from .config import HDBSCAN_MIN_CLUSTER_SIZE, HDBSCAN_MIN_SAMPLES

def run_clustering(df_anom, feat_tree_anom):
    if len(df_anom) == 0:
        return pd.Series(), pd.DataFrame()
        
    X = feat_tree_anom.values
    scaled_X = StandardScaler().fit_transform(X)
    
    clusterer = HDBSCAN(min_cluster_size=max(2, min(len(X), HDBSCAN_MIN_CLUSTER_SIZE)), 
                        min_samples=HDBSCAN_MIN_SAMPLES, 
                        metric='euclidean')
    labels = clusterer.fit_predict(scaled_X)
    
    if len(X) > 1:
        pca = PCA(n_components=2)
        pca_coords = pca.fit_transform(scaled_X)
    else:
        pca_coords = np.zeros((len(X), 2))
        
    pca_df = pd.DataFrame(pca_coords, columns=['pca_x', 'pca_y'], index=df_anom.index)
    pca_df['cluster_id'] = labels
    
    return pca_df

def extract_cluster_summaries(df_anom, pca_df_anom, df_logs_anom):
    summaries = []
    labels = pca_df_anom['cluster_id'].unique()
    for lbl in labels:
        cluster_idx = pca_df_anom[pca_df_anom['cluster_id'] == lbl].index
        
        cluster_logs = df_logs_anom.loc[cluster_idx]
        cluster_scores = df_anom.loc[cluster_idx, 'fused_score']
        
        top5_idx = cluster_scores.nlargest(5).index
        rep_logs = cluster_logs.loc[top5_idx].to_dict(orient='records')
        
        mean_resp = float(cluster_logs['response_time_ms'].fillna(0).mean())
        mean_bytes = float(cluster_logs['bytes_transferred'].fillna(0).mean())
        mean_fused = float(cluster_scores.mean())
        
        top_ips = cluster_logs['source_ip'].value_counts().nlargest(3).index.tolist()
        top_methods = cluster_logs['http_method'].value_counts().nlargest(3).index.tolist()
        top_status = [int(s) for s in cluster_logs['status_code'].value_counts().nlargest(3).index]
        
        failures = cluster_logs['status_code'].astype(str).str.startswith(('4', '5'))
        failure_rate = float(failures.mean())
        
        summaries.append({
            'cluster_id': int(lbl),
            'size': len(cluster_idx),
            'log_indices': [int(x) for x in cluster_idx],
            'representative_logs': rep_logs,
            'mean_response_time_ms': mean_resp,
            'mean_bytes_transferred': mean_bytes,
            'mean_fused_score': mean_fused,
            'top_source_ips': top_ips,
            'top_methods': top_methods,
            'top_status_codes': top_status,
            'failure_rate': failure_rate
        })
        
    return summaries
