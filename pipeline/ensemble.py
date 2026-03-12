import numpy as np
import pandas as pd
from .config import SIGNATURE_SCORE_FLOOR, CONFIRMED_SCORE_FLOOR


def run_ensemble(detector, feat_ae, feat_tree,
                 signature_mask: np.ndarray = None,
                 signature_hits: dict = None):
    """
    Run all 4 detectors, merge votes, then merge with signature engine results.

    Parameters
    ----------
    signature_mask : np.ndarray bool, shape (N,)  — pre-computed by signature_engine.scan()
    signature_hits : dict {row_idx: list[str]}     — per-row signature category matches
    """
    scores = {}
    flags  = {}

    scores['autoencoder'],      flags['autoencoder']      = detector.predict_ae(feat_ae.values)
    scores['isolation_forest'], flags['isolation_forest'] = detector.predict_if(feat_tree.values)
    scores['ocsvm'],            flags['ocsvm']            = detector.predict_ocsvm(feat_tree.values)
    scores['lof'],              flags['lof']              = detector.predict_lof(feat_tree.values)

    loaded_models = []
    has_flags     = []
    has_scores    = []

    for mod in ['autoencoder', 'isolation_forest', 'ocsvm', 'lof']:
        if scores[mod] is not None:
            loaded_models.append(mod)
            has_scores.append(scores[mod])
            has_flags.append(flags[mod])

    n_loaded = len(loaded_models)
    if n_loaded == 0:
        return pd.DataFrame(), loaded_models

    threshold   = int(np.ceil(n_loaded / 2.0))
    flags_mat   = np.column_stack(has_flags)
    scores_mat  = np.column_stack(has_scores)

    vote_count  = flags_mat.sum(axis=1)
    ml_mask     = vote_count >= threshold
    fused_score = scores_mat.mean(axis=1)

    # -------------------------------------------------------------------
    # Merge with signature engine
    # -------------------------------------------------------------------
    if signature_mask is None:
        signature_mask = np.zeros(len(feat_ae), dtype=bool)
    if signature_hits is None:
        signature_hits = {}

    final_mask = ml_mask | signature_mask

    # Confidence tiers
    confirmed  = ml_mask & signature_mask
    ml_only    = ml_mask & ~signature_mask
    sig_only   = ~ml_mask & signature_mask

    confidence_tier = np.where(confirmed, "confirmed",
                      np.where(ml_only,   "ml_only",
                      np.where(sig_only,  "sig_only", "normal")))

    # Apply fused_score floors
    fused_score[signature_mask] = np.maximum(fused_score[signature_mask], SIGNATURE_SCORE_FLOOR)
    fused_score[confirmed]      = np.maximum(fused_score[confirmed],      CONFIRMED_SCORE_FLOOR)

    # -------------------------------------------------------------------
    # Build result DataFrame
    # -------------------------------------------------------------------
    df_res = pd.DataFrame({
        'is_anomaly':       final_mask,
        'vote_count':       vote_count,
        'fused_score':      fused_score,
        'confidence_tier':  confidence_tier,
    }, index=feat_ae.index)

    # Attach matched_signatures per row
    idx_array = feat_ae.index.to_numpy()
    df_res['matched_signatures'] = [
        signature_hits.get(int(idx), []) for idx in idx_array
    ]

    # is_critical: top 10% of anomaly set by fused_score
    df_res['is_critical'] = False
    anom_idx = df_res[df_res['is_anomaly']].index
    if len(anom_idx) > 0:
        n_crit   = max(1, int(np.ceil(0.1 * len(anom_idx))))
        crit_idx = df_res.loc[anom_idx].nlargest(n_crit, 'fused_score').index
        df_res.loc[crit_idx, 'is_critical'] = True

    for mod in ['autoencoder', 'isolation_forest', 'ocsvm', 'lof']:
        if mod in loaded_models:
            df_res[f'score_{mod}'] = scores[mod]
            df_res[f'flag_{mod}']  = flags[mod]
        else:
            df_res[f'score_{mod}'] = np.nan
            df_res[f'flag_{mod}']  = False

    return df_res, loaded_models
