from typing import List, Tuple, Optional
from sklearn.ensemble import IsolationForest  # type: ignore
import numpy as np
import logging
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
from . import models
import os
import joblib
import json

MODEL_PATH = os.environ.get("MODEL_PATH", os.path.join(os.path.dirname(__file__), "data", "model_isoforest.joblib"))
META_PATH = MODEL_PATH + '.meta'

class AnomalyService:
	def __init__(self, min_samples: int = 50):
		self.model: Optional[IsolationForest] = None
		self.min_samples = min_samples
		self.contamination = 0.05
		self._ensure_dir()
		self._load()

	def _ensure_dir(self):
		os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

	def _save(self):
		if self.model is not None:
			# persist model
			joblib.dump(self.model, MODEL_PATH)
			# record metadata (last trained, contamination)
			try:
				meta = {
					"last_trained": datetime.utcnow().isoformat(),
					"contamination": getattr(self.model, "contamination", getattr(self, "contamination", None)),
				}
				with open(META_PATH, 'w') as f:
					json.dump(meta, f)
			except Exception:
				logging.getLogger(__name__).exception("Failed to write model meta file")

	def _load(self):
		try:
			self.model = joblib.load(MODEL_PATH)
		except Exception:
			self.model = None

	def _extract_features(self, probes: List[models.Probe]) -> np.ndarray:
		# Features: rssi (fill -100 if None), ssid length, hour of day
		features: List[List[float]] = []
		for p in probes:
			rssi = p.rssi if p.rssi is not None else -100.0
			ssid_len = float(len(p.ssid_probe or ""))
			hour = float((p.timestamp or datetime.utcnow()).hour)
			features.append([rssi, ssid_len, hour])
		return np.array(features, dtype=float) if features else np.empty((0, 3))

	def retrain(self, db: Session, window_minutes: int = 60, contamination: Optional[float] = None) -> bool:
		cutoff = datetime.utcnow() - timedelta(minutes=window_minutes)
		probes = (
			db.query(models.Probe)
			.filter(models.Probe.timestamp >= cutoff)
			.order_by(models.Probe.timestamp.desc())
			.limit(2000)
			.all()
		)
		X = self._extract_features(probes)
		# basic sanitization: replace NaN/Inf and ensure numeric
		if X.size > 0:
			X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
		# ensure we have enough samples
		if X.shape[0] < self.min_samples:
			self.model = None
			logging.getLogger(__name__).info("Not enough samples for retrain: %d < %d", X.shape[0], self.min_samples)
			return False
		cont = contamination if contamination is not None else self.contamination
		# Validate contamination to be compatible with scikit-learn parameter constraints.
		# Accept 'auto' or float in (0.0, 0.5]. If invalid, fall back to sensible default 0.05.
		try:
			if isinstance(cont, str) and cont == 'auto':
				valid_cont = 'auto'
			else:
				valid_cont = float(cont)
				# enforce (0.0, 0.5]
				if not (0.0 < valid_cont <= 0.5):
					logging.getLogger(__name__).warning("Provided contamination %s out of range; falling back to 0.05", cont)
					valid_cont = 0.05
		except Exception:
			logging.getLogger(__name__).warning("Invalid contamination value %r; falling back to 0.05", cont)
			valid_cont = 0.05
		# Train model with safety wrapper and timing
		try:
			logger = logging.getLogger(__name__)
			start = datetime.utcnow()
			self.model = IsolationForest(n_estimators=200, contamination=valid_cont, random_state=42)
			self.model.fit(X)
			self._save()
			end = datetime.utcnow()
			logger.info("Retrain complete: samples=%d duration=%s contamination=%s", X.shape[0], str(end - start), valid_cont)
		except Exception:
			logging.getLogger(__name__).exception("Retrain failed")
			# do not propagate exceptions - keep existing model or set to None
			self.model = None
			return False
		# record last trained in-memory
		try:
			self.last_trained = datetime.utcnow()
		except Exception:
			self.last_trained = None
		return True

	def score_probe(self, probe: models.Probe) -> float:
		if self.model is None:
			return 0.2  # neutral-low suspicion when no model
		X = self._extract_features([probe])
		if X.shape[0] == 0:
			return 0.2
		# IsolationForest decision_function: higher is normal; convert to [0..1] suspicion
		# Some scikit-learn versions / serialized models may not have `offset_` present
		# (decision_function internally does score_samples(X) - offset_). Be resilient:
		try:
			raw = float(self.model.decision_function(X)[0])
		except Exception:
			# Fallback: use score_samples and subtract offset_ if available, else assume 0
			try:
				samples_score = float(self.model.score_samples(X)[0])
				offset = getattr(self.model, "offset_", 0.0)
				raw = samples_score - offset
			except Exception:
				# If everything fails, return neutral score
				return 0.2
		# Normalize approximately: typical range [-0.5, 0.5] -> suspicion 0..1 (inverted)
		suspicion = 1.0 - (raw + 0.5)
		return max(0.0, min(1.0, suspicion))

anomaly_service = AnomalyService()
