from fastapi.testclient import TestClient
import os

os.environ["DB_PATH"] = ":memory:"
from app.main import app  # noqa: E402

client = TestClient(app)

def test_health():
	r = client.get("/health")
	assert r.status_code == 200
	assert r.json()["status"] == "ok"


def test_probe_ingest_without_token_ok_when_no_ingest_set():
	payload = {
		"device_mac": "AA:BB:CC:DD:EE:FF",
		"ssid_probe": "TestNet",
		"rssi": -40,
	}
	r = client.post("/probes", json=payload)
	assert r.status_code in (200, 201)
