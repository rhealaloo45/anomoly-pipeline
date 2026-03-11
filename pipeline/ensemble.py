import numpy as np
import pandas as pd

def run_ensemble(detector, feat_ae, feat_tree):
    scores = {}
    flags = {}
    
    scores['autoencoder'], flags['autoencoder'] = detector.predict_ae(feat_ae.values)
    scores['isolation_forest'], flags['isolation_forest'] = detector.predict_if(feat_tree.values)
    scores['ocsvm'], flags['ocsvm'] = detector.predict_ocsvm(feat_tree.values)
    scores['lof'], flags['lof'] = detector.predict_lof(feat_tree.values)
    
    loaded_models = []
    has_flags = []
    has_scores = []
    
    for mod in ['autoencoder', 'isolation_forest', 'ocsvm', 'lof']:
        if scores[mod] is not None:
            loaded_models.append(mod)
            has_scores.append(scores[mod])
            has_flags.append(flags[mod])
            
    n_loaded = len(loaded_models)
    if n_loaded == 0:
        return pd.DataFrame(), loaded_models
        
    threshold = int(np.ceil(n_loaded / 2.0))
    
    flags_mat = np.column_stack(has_flags)
    scores_mat = np.column_stack(has_scores)
    
    vote_count = flags_mat.sum(axis=1)
    is_anomaly = vote_count >= threshold
    fused_score = scores_mat.mean(axis=1)
    
    df_res = pd.DataFrame({
        'is_anomaly': is_anomaly,
        'vote_count': vote_count,
        'fused_score': fused_score
    }, index=feat_ae.index)
    
    df_res['is_critical'] = False
    anom_idx = df_res[df_res['is_anomaly']].index
    if len(anom_idx) > 0:
        n_crit = max(1, int(np.ceil(0.1 * len(anom_idx))))
        crit_idx = df_res.loc[anom_idx].nlargest(n_crit, 'fused_score').index
        df_res.loc[crit_idx, 'is_critical'] = True
        
    for mod in ['autoencoder', 'isolation_forest', 'ocsvm', 'lof']:
        if mod in loaded_models:
            df_res[f'score_{mod}'] = scores[mod]
            df_res[f'flag_{mod}'] = flags[mod]
        else:
            df_res[f'score_{mod}'] = np.nan
            df_res[f'flag_{mod}'] = False
            
    return df_res, loaded_models
