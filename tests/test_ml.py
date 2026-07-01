import os
import time
import pytest
from datetime import datetime, timedelta

# Some test environments may not have sklearn installed; skip in that case.
pytest.importorskip('sklearn')

from backend.app.ml import anomaly_service, MODEL_PATH
from backend.app.db import SessionLocal
from backend.app import models


def test_retrain_normalizes_contamination(tmp_path):
    # Use an in-memory DB session (tests use the project's sqlite file by default)
    db = SessionLocal()
    try:
        # Insert synthetic probes to ensure there are enough samples
        now = datetime.utcnow()
        for i in range(60):
            p = models.Probe(device_id=9999, ssid_probe=f"t{i}", rssi=-30.0, timestamp=now)
            db.add(p)
        db.commit()
        # Call retrain with invalid contamination
        ok = anomaly_service.retrain(db, window_minutes=60, contamination=1.0)
        assert ok is True
        # Model file should exist
        assert os.path.exists(MODEL_PATH)
        # Meta file should exist
        meta = MODEL_PATH + '.meta'
        assert os.path.exists(meta)
        # meta should contain last_trained
        import json

        with open(meta, 'r') as f:
            data = json.load(f)
        assert 'last_trained' in data
        assert data['contamination'] != 1.0
    finally:
        db.close()
