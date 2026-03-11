import os
import numpy as np
import joblib
import tensorflow as tf
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from .config import MODELS_DIR, IF_CONTAMINATION, OCSVM_NU, LOF_CONTAMINATION, TRAIN_SUBSAMPLE_MAX

os.environ['TF_CPP_MIN_LOG_LEVEL'] = '2'

def build_autoencoder(n_cols):
    inputs = tf.keras.Input(shape=(n_cols,))
    x = tf.keras.layers.Dense(max(16, n_cols // 2), activation='relu')(inputs)
    x = tf.keras.layers.Dense(max(4, n_cols // 3), activation='relu')(x)
    x = tf.keras.layers.Dense(max(16, n_cols // 2), activation='relu')(x)
    outputs = tf.keras.layers.Dense(n_cols, activation='sigmoid')(x)
    model = tf.keras.Model(inputs=inputs, outputs=outputs)
    model.compile(optimizer='adam', loss='mse')
    return model

class AnomalyDetector:
    def __init__(self):
        self.ae = None
        self.ae_meta = {}
        self.iforest = None
        self.ocsvm = None
        self.ocsvm_scaler = None
        self.lof = None
        self.lof_scaler = None
        self.meta = {}

    def train_ae(self, X):
        n = X.shape[1]
        self.ae = build_autoencoder(n)
        self.ae.fit(X, X, epochs=10, batch_size=256, verbose=1, validation_split=0.1)
        recon = self.ae.predict(X, verbose=0)
        mse = np.mean(np.square(X - recon), axis=1)
        self.ae_meta['mean'] = float(np.mean(mse))
        self.ae_meta['std'] = float(np.std(mse))
        self.ae_meta['min'] = float(np.min(mse))
        self.ae_meta['max'] = float(np.max(mse))
        self.ae_meta['threshold'] = self.ae_meta['mean'] + 2.5 * self.ae_meta['std']
        
    def predict_ae(self, X):
        if self.ae is None: return None, None
        recon = self.ae.predict(X, verbose=0)
        mse = np.mean(np.square(X - recon), axis=1)
        mn, mx = self.ae_meta['min'], self.ae_meta['max']
        if mx == mn: mx += 1e-7
        norm_score = (mse - mn) / (mx - mn)
        norm_score = np.clip(norm_score, 0, 1)
        flags = mse > self.ae_meta['threshold']
        return norm_score, flags

    def train_if(self, X):
        self.iforest = IsolationForest(n_estimators=300, contamination=IF_CONTAMINATION, random_state=42, n_jobs=-1)
        self.iforest.fit(X)
        scores = self.iforest.score_samples(X)
        self.meta['if_min'] = float(np.min(scores))
        self.meta['if_max'] = float(np.max(scores))

    def predict_if(self, X):
        if self.iforest is None: return None, None
        scores = self.iforest.score_samples(X)
        flags = self.iforest.predict(X) == -1
        if not np.any(flags): 
            thresh = np.percentile(scores, 5)
            flags = scores < thresh
        mn, mx = self.meta['if_min'], self.meta['if_max']
        norm_score = (scores - mx) / (mn - mx) if mx != mn else np.zeros_like(scores)
        return np.clip(norm_score, 0, 1), flags

    def train_ocsvm(self, X):
        self.ocsvm_scaler = StandardScaler()
        X_scaled = self.ocsvm_scaler.fit_transform(X)
        if len(X_scaled) > TRAIN_SUBSAMPLE_MAX:
            idx = np.random.choice(len(X_scaled), TRAIN_SUBSAMPLE_MAX, replace=False)
            X_samp = X_scaled[idx]
        else:
            X_samp = X_scaled
            
        self.ocsvm = OneClassSVM(kernel='rbf', nu=OCSVM_NU, gamma='scale')
        self.ocsvm.fit(X_samp)
        scores = self.ocsvm.score_samples(X_scaled)
        self.meta['ocsvm_min'] = float(np.min(scores))
        self.meta['ocsvm_max'] = float(np.max(scores))

    def predict_ocsvm(self, X):
        if self.ocsvm is None: return None, None
        X_scaled = self.ocsvm_scaler.transform(X)
        scores = self.ocsvm.score_samples(X_scaled)
        flags = self.ocsvm.predict(X_scaled) == -1
        mn, mx = self.meta['ocsvm_min'], self.meta['ocsvm_max']
        norm_score = (scores - mx) / (mn - mx) if mx != mn else np.zeros_like(scores)
        return np.clip(norm_score, 0, 1), flags

    def train_lof(self, X):
        self.lof_scaler = StandardScaler()
        X_scaled = self.lof_scaler.fit_transform(X)
        self.lof = LocalOutlierFactor(n_neighbors=20, contamination=LOF_CONTAMINATION, novelty=True, n_jobs=-1)
        self.lof.fit(X_scaled)
        scores = self.lof.score_samples(X_scaled)
        self.meta['lof_min'] = float(np.min(scores))
        self.meta['lof_max'] = float(np.max(scores))

    def predict_lof(self, X):
        if self.lof is None: return None, None
        X_scaled = self.lof_scaler.transform(X)
        scores = self.lof.score_samples(X_scaled)
        flags = self.lof.predict(X_scaled) == -1
        mn, mx = self.meta['lof_min'], self.meta['lof_max']
        norm_score = (scores - mx) / (mn - mx) if mx != mn else np.zeros_like(scores)
        return np.clip(norm_score, 0, 1), flags

    def save_models(self):
        if self.ae is not None:
            self.ae.save(os.path.join(MODELS_DIR, 'ae_model.keras'))
            joblib.dump(self.ae_meta, os.path.join(MODELS_DIR, 'ae_meta.pkl'))
        if self.iforest is not None:
            joblib.dump(self.iforest, os.path.join(MODELS_DIR, 'iforest.pkl'))
        if self.ocsvm is not None:
            joblib.dump(self.ocsvm, os.path.join(MODELS_DIR, 'ocsvm.pkl'))
            joblib.dump(self.ocsvm_scaler, os.path.join(MODELS_DIR, 'ocsvm_scaler.pkl'))
        if self.lof is not None:
            joblib.dump(self.lof, os.path.join(MODELS_DIR, 'lof.pkl'))
            joblib.dump(self.lof_scaler, os.path.join(MODELS_DIR, 'lof_scaler.pkl'))
        joblib.dump(self.meta, os.path.join(MODELS_DIR, 'meta.pkl'))
        
    def load_models(self):
        try:
            self.ae = tf.keras.models.load_model(os.path.join(MODELS_DIR, 'ae_model.keras'))
            self.ae_meta = joblib.load(os.path.join(MODELS_DIR, 'ae_meta.pkl'))
        except Exception:
            self.ae = None
        try:
            self.iforest = joblib.load(os.path.join(MODELS_DIR, 'iforest.pkl'))
        except Exception:
            self.iforest = None
        try:
            self.ocsvm = joblib.load(os.path.join(MODELS_DIR, 'ocsvm.pkl'))
            self.ocsvm_scaler = joblib.load(os.path.join(MODELS_DIR, 'ocsvm_scaler.pkl'))
        except Exception:
            self.ocsvm = None
        try:
            self.lof = joblib.load(os.path.join(MODELS_DIR, 'lof.pkl'))
            self.lof_scaler = joblib.load(os.path.join(MODELS_DIR, 'lof_scaler.pkl'))
        except Exception:
            self.lof = None
        try:
            self.meta = joblib.load(os.path.join(MODELS_DIR, 'meta.pkl'))
        except Exception:
            pass
