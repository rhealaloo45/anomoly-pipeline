import numpy as np
import pandas as pd
from hdbscan import HDBSCAN
from sklearn.preprocessing import StandardScaler
from sklearn.decomposition import PCA
from .config import HDBSCAN_MIN_CLUSTER_SIZE, HDBSCAN_MIN_SAMPLES, CLUSTER_FEATURE_COLS


def run_clustering(df_anom, feat_tree_anom):
    if len(df_anom) == 0:
        return pd.DataFrame()

    # Use security-relevant feature subset for clustering
    cols = [c for c in CLUSTER_FEATURE_COLS if c in feat_tree_anom.columns]
    X = feat_tree_anom[cols].values if cols else feat_tree_anom.values

    scaled_X = StandardScaler().fit_transform(X)

    clusterer = HDBSCAN(
        min_cluster_size=max(2, min(len(X), HDBSCAN_MIN_CLUSTER_SIZE)),
        min_samples=HDBSCAN_MIN_SAMPLES,
        metric='euclidean'
    )
    labels = clusterer.fit_predict(scaled_X)

    if len(X) > 1:
        n_comp   = min(2, X.shape[1])
        pca      = PCA(n_components=n_comp)
        pca_out  = pca.fit_transform(scaled_X)
        pca_x    = pca_out[:, 0]
        pca_y    = pca_out[:, 1] if n_comp > 1 else np.zeros(len(X))
    else:
        pca_x = pca_y = np.zeros(len(X))

    pca_df = pd.DataFrame(
        {'pca_x': pca_x, 'pca_y': pca_y, 'cluster_id': labels},
        index=df_anom.index
    )
    return pca_df


def extract_cluster_summaries(df_anom, pca_df_anom, df_logs_anom):
    summaries = []
    if pca_df_anom.empty:
        return summaries

    labels = pca_df_anom['cluster_id'].unique()
    for lbl in labels:
        cluster_idx  = pca_df_anom[pca_df_anom['cluster_id'] == lbl].index
        cluster_logs = df_logs_anom.loc[cluster_idx]
        cluster_anom = df_anom.loc[cluster_idx]
        cluster_scores = cluster_anom['fused_score']

        top5_idx = cluster_scores.nlargest(5).index
        # Attach matched_signatures to each representative log dict
        rep_logs = []
        for i in top5_idx:
            log_dict = cluster_logs.loc[i].to_dict() if i in cluster_logs.index else {}
            log_dict['matched_signatures'] = list(cluster_anom.at[i, 'matched_signatures']) \
                if 'matched_signatures' in cluster_anom.columns else []
            rep_logs.append(log_dict)

        mean_resp  = float(cluster_logs['response_time_ms'].fillna(0).mean())
        mean_bytes = float(cluster_logs['bytes_transferred'].fillna(0).mean())
        mean_fused = float(cluster_scores.mean())

        top_ips     = cluster_logs['source_ip'].value_counts().nlargest(3).index.tolist()
        top_methods = cluster_logs['http_method'].value_counts().nlargest(3).index.tolist()
        top_status  = [int(s) for s in cluster_logs['status_code'].value_counts().nlargest(3).index]

        failures     = cluster_logs['status_code'].astype(str).str.startswith(('4', '5'))
        failure_rate = float(failures.mean())

        # Dominant signature: most common non-empty signature across cluster rows
        dominant_signature = ""
        if 'matched_signatures' in cluster_anom.columns:
            all_sigs = []
            for sigs in cluster_anom['matched_signatures']:
                if isinstance(sigs, list):
                    all_sigs.extend(sigs)
            if all_sigs:
                from collections import Counter
                dominant_signature = Counter(all_sigs).most_common(1)[0][0]

        summaries.append({
            'cluster_id':            int(lbl),
            'size':                  len(cluster_idx),
            'log_indices':           [int(x) for x in cluster_idx],
            'representative_logs':   rep_logs,
            'mean_response_time_ms': mean_resp,
            'mean_bytes_transferred':mean_bytes,
            'mean_fused_score':      mean_fused,
            'top_source_ips':        top_ips,
            'top_methods':           top_methods,
            'top_status_codes':      top_status,
            'failure_rate':          failure_rate,
            'dominant_signature':    dominant_signature,
        })

    return summaries
