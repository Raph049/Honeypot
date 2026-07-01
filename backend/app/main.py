from fastapi import FastAPI, Depends, BackgroundTasks, Header, HTTPException, Query, Body
from fastapi.security import HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from typing import List, Optional
from .db import Base, engine, get_db, SessionLocal
from . import models, schemas, crud
from .ml import anomaly_service
from .auth import ADMIN_USER, ADMIN_PASS, tokens, require_auth, check_ingest, bearer_scheme
import csv
from io import StringIO
from .vendor import lookup_vendor, load_vendor_map_from_csv, save_vendor_map_to_file
from .notify import notify_slack, notify_email
import asyncio
from .ratelimit import require_rate_limit
from collections import Counter, defaultdict
import os
import subprocess
import shutil
from pathlib import Path
import logging
from . import auth as _auth


def _authorize_request(authorization: Optional[str], token: Optional[str]) -> bool:
	"""Validate request either via Authorization header (Bearer) or token query param.
	Returns True if authorized, False otherwise.
	"""
	# Allow global DISABLE_AUTH for local dev
	if _auth.DISABLE_AUTH:
		return True
	# Check Authorization header
	if authorization:
		try:
			parts = authorization.split()
			if len(parts) == 2 and parts[0].lower() == 'bearer':
				return _auth.tokens.verify(parts[1])
		except Exception:
			return False
	# Check token query param
	if token:
		try:
			return _auth.tokens.verify(token)
		except Exception:
			return False
	return False


def _normalize_contamination(val):
	"""Ensure contamination is 'auto' or a float in (0.0, 0.5]. Fall back to 0.05."""
	try:
		if isinstance(val, str) and val == 'auto':
			return 'auto'
		f = float(val)
		if 0.0 < f <= 0.5:
			return f
		# out of range
		logging.getLogger(__name__).warning("anomaly_contamination %r out of range; using 0.05", val)
	except Exception:
		logging.getLogger(__name__).warning("Invalid anomaly_contamination %r; using 0.05", val)
	return 0.05

Base.metadata.create_all(bind=engine)

app = FastAPI(title="WiFi Honeypot Backend")

app.add_middleware(
	CORSMiddleware,
	allow_origins=["*"],
	allow_credentials=True,
	allow_methods=["*"],
	allow_headers=["*"],
)

# Serve static dashboard under /ui to avoid shadowing API routes
app.mount("/ui", StaticFiles(directory=str(__file__).rsplit("/", 1)[0] + "/static", html=True), name="static")

@app.get("/")
def root_redirect():
	return RedirectResponse(url="/ui/")

@app.get("/health")
def health():
	return {"status": "ok"}

# --- Auth ---
@app.post("/auth/login")
def login(body: dict):
	username = str(body.get("username", ""))
	password = str(body.get("password", ""))
	if username == ADMIN_USER and password == ADMIN_PASS:
		token = tokens.issue()
		return {"token": token}
	raise HTTPException(status_code=401, detail="Invalid credentials")


# Debug/status endpoint for auth state (safe: returns masked token and TTL)
@app.get("/auth/status")
def auth_status():
	try:
		t = _auth.tokens._token if getattr(_auth.tokens, '_token', None) else None
		masked = (t[:6] + '...') if t else None
		rem = _auth.tokens.remaining_ttl()
		return {
			"disable_auth": _auth.DISABLE_AUTH,
			"token_present": bool(t),
			"masked_token": masked,
			"remaining_ttl": rem,
		}
	except Exception:
		raise HTTPException(status_code=500, detail="Auth status unavailable")


@app.post("/auth/refresh")
def auth_refresh(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)):
	"""Rotate (refresh) the current token if valid. Returns the new token."""
	token = credentials.credentials if credentials else None
	if not token:
		raise HTTPException(status_code=401, detail="Unauthorized")
	new = tokens.refresh(token)
	if not new:
		raise HTTPException(status_code=401, detail="Invalid or expired token")
	return {"token": new}

# --- Ingest Probes (optional token via header) ---
@app.post("/probes", response_model=schemas.Probe)
async def post_probe(probe_in: schemas.ProbeCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db), x_ingest_token: Optional[str] = Header(default=None, alias="X-Ingest-Token"), _ = Depends(require_rate_limit)):
	check_ingest(x_ingest_token)
	device = crud.get_or_create_device_by_mac(db, probe_in.device_mac)
	# set vendor if missing
	if not device.vendor:
		device.vendor = lookup_vendor(device.mac)
	crud.update_device_seen(db, device)
	probe = crud.create_probe(
		db,
		device_id=device.id,
		ssid_probe=probe_in.ssid_probe,
		rssi=probe_in.rssi,
		raw_frame=probe_in.raw_frame,
		timestamp=probe_in.timestamp,
	)
	# Score with ML
	score = anomaly_service.score_probe(probe)
	device.suspicion_score = max(device.suspicion_score, score)
	db.add(device)
	db.commit()
	# Alerts + notifications
	if score >= 0.9:
		crud.create_alert(db, device.id, type_="anomaly", severity="red", message=f"High anomaly score: {score:.2f}")
		background_tasks.add_task(notify_slack, f"RED anomaly: {device.mac} score={score:.2f}")
		background_tasks.add_task(notify_email, "Honeypot RED anomaly", f"Device {device.mac} vendor={device.vendor} score={score:.2f}")
	elif score >= 0.7:
		crud.create_alert(db, device.id, type_="anomaly", severity="yellow", message=f"Elevated anomaly score: {score:.2f}")
		background_tasks.add_task(notify_slack, f"YELLOW anomaly: {device.mac} score={score:.2f}")
	# Background retrain occasionally
	background_tasks.add_task(anomaly_service.retrain, db)
	# Return shape that includes device_mac to satisfy response model
	return {
		"id": probe.id,
		"device_id": probe.device_id,
		"device_mac": device.mac,
		"ssid_probe": probe.ssid_probe,
		"rssi": probe.rssi,
		"raw_frame": probe.raw_frame,
		"timestamp": probe.timestamp,
	}

# --- Vendor OUI upload ---
@app.post("/vendor/oui", dependencies=[Depends(require_auth)])
def upload_oui(body: dict):
	csv_text = body.get("csv", "")
	if not csv_text:
		raise HTTPException(status_code=400, detail="csv required")
	save_vendor_map_to_file(csv_text)
	load_vendor_map_from_csv(csv_text)
	return {"ok": True}


# Lookup vendor by MAC (protected)
@app.get("/vendor/{mac}", dependencies=[Depends(require_auth)])
def vendor_lookup(mac: str):
	"""Return vendor name for a given MAC address (tries DB value first)."""
	mac = str(mac).strip()
	# Try to find a device row first
	with SessionLocal() as db:
		dev = db.query(models.Device).filter(models.Device.mac == mac).first()
		if dev and dev.vendor:
			return {"mac": mac, "vendor": dev.vendor}
	# Fallback to OUI lookup
	vendor_name = lookup_vendor(mac)
	return {"mac": mac, "vendor": vendor_name}


# Get vendor for a device id (protected)
@app.get("/devices/{device_id}/vendor", dependencies=[Depends(require_auth)])
def device_vendor(device_id: int, db: Session = Depends(get_db)):
	dev = db.query(models.Device).filter(models.Device.id == device_id).first()
	if not dev:
		raise HTTPException(status_code=404, detail="Device not found")
	vendor_name = dev.vendor or lookup_vendor(dev.mac)
	return {"id": dev.id, "mac": dev.mac, "vendor": vendor_name}

# Background scheduler for ML retrain
async def retrain_scheduler():
	await asyncio.sleep(2)
	from sqlalchemy.orm import sessionmaker
	Session = sessionmaker(bind=engine)
	while True:
		with Session() as db:
			# Load settings
			s = db.query(models.Settings).first()
			interval = (s.retrain_interval_sec if s else 300)
			raw_cont = s.anomaly_contamination if s else 0.05
			cont = _normalize_contamination(raw_cont)
			# If the stored value is invalid and normalization changed it, persist the corrected value
			if s and cont != raw_cont:
				logging.getLogger(__name__).warning("anomaly_contamination %s out of range; using %s", raw_cont, cont)
				try:
					s.anomaly_contamination = cont
					db.add(s)
					db.commit()
				except Exception:
					logging.getLogger(__name__).exception("Failed to persist normalized anomaly_contamination")
			anomaly_service.contamination = cont
			try:
				anomaly_service.retrain(db)
			except Exception:
				pass
		await asyncio.sleep(max(30, interval))

@app.on_event("startup")
async def on_startup():
	# Ensure default settings row
	with SessionLocal() as db:
		if not db.query(models.Settings).first():
			s = models.Settings()
			db.add(s)
			db.commit()
	# Log auth/token info for local development visibility
	try:
		logger = logging.getLogger("uvicorn")
		# print to same logger used by uvicorn when available
		logger.info(f"Auth disabled (DISABLE_AUTH) = {_auth.DISABLE_AUTH}")
		logger.info(f"Token store path = {_auth.TOKEN_STORE_PATH}")
		logger.info(f"Token TTL seconds = {_auth.TOKEN_TTL_SECONDS}")
		# show whether a token exists and remaining TTL
		try:
			rem = _auth.tokens.remaining_ttl()
			has = _auth.tokens.verify(_auth.tokens._token) if getattr(_auth.tokens, '_token', None) else False
			logger.info(f"Token present = {has}, remaining_ttl = {rem}")
		except Exception:
			logger.info("Token info unavailable")
	except Exception:
		# best-effort logging; don't fail startup
		pass

	# Kick off scheduler
	asyncio.create_task(retrain_scheduler())

# --- Secured dashboard APIs with filters ---
@app.get("/devices", response_model=List[schemas.Device], dependencies=[Depends(require_auth)])
def list_devices(
	db: Session = Depends(get_db),
	q: Optional[str] = Query(default=None),
	page: int = Query(default=1, ge=1),
	per_page: int = Query(default=50, ge=1, le=500),
):
	query = db.query(models.Device)
	if q:
		like = f"%{q}%"
		query = query.filter((models.Device.mac.ilike(like)) | (models.Device.vendor.ilike(like)) | (models.Device.status.ilike(like)))
	total = query.count()
	items = query.order_by(models.Device.last_seen.desc()).offset((page-1)*per_page).limit(per_page).all()
	# Return ORM objects for Pydantic model compatibility but also include frontend-friendly aliases
	out = []
	for d in items:
		out.append({
			"id": d.id,
			"mac": d.mac,
			"vendor": d.vendor,
			"device_type": d.device_type,
			"status": d.status,
			"notes": d.notes,
			"latitude": d.latitude,
			"longitude": d.longitude,
			"last_seen": d.last_seen,
			"suspicion_score": d.suspicion_score,
			# Frontend expects `threat_score` and `ssid` keys in places — provide aliases
			"threat_score": d.suspicion_score,
			"ssid": None,
			"blacklisted": d.blacklisted,
		})
	return out

@app.get("/devices/{device_id}", response_model=schemas.Device, dependencies=[Depends(require_auth)])
def get_device(device_id: int, db: Session = Depends(get_db)):
	return db.query(models.Device).filter(models.Device.id == device_id).first()

@app.get("/activity", response_model=List[schemas.Probe], dependencies=[Depends(require_auth)])
def recent_activity(
	db: Session = Depends(get_db),
	q: Optional[str] = Query(default=None),
	page: int = Query(default=1, ge=1),
	per_page: int = Query(default=50, ge=1, le=1000),
):
	query = db.query(models.Probe)
	if q:
		like = f"%{q}%"
		query = query.filter((models.Probe.ssid_probe.ilike(like)) | (models.Probe.raw_frame.ilike(like)))
	items = query.order_by(models.Probe.timestamp.desc()).offset((page-1)*per_page).limit(per_page).all()
	# Convert ORM objects to include both API-friendly and frontend-friendly keys
	out = []
	for p in items:
		device_mac = None
		device_vendor = None
		try:
			if p.device is not None:
				device_mac = p.device.mac
				device_vendor = p.device.vendor
		except Exception:
			device_mac = None
			device_vendor = None
		record = {
			# Primary API fields (match schemas.Probe)
			"id": p.id,
			"device_id": p.device_id,
			"device_mac": device_mac,
			"ssid_probe": p.ssid_probe,
			"rssi": p.rssi,
			"raw_frame": p.raw_frame,
			"timestamp": p.timestamp,
			# Frontend-friendly aliases
			"mac": device_mac,
			"ssid": p.ssid_probe,
			"vendor": device_vendor,
			"event_type": "probe",
		}
		out.append(record)
	return out

@app.get("/alerts", response_model=List[schemas.Alert], dependencies=[Depends(require_auth)])
def list_alerts(
	db: Session = Depends(get_db),
	severity: Optional[str] = Query(default=None),
	page: int = Query(default=1, ge=1),
	per_page: int = Query(default=100, ge=1, le=1000),
):
	query = db.query(models.Alert)
	if severity:
		query = query.filter(models.Alert.severity == severity)
	items = query.order_by(models.Alert.timestamp.desc()).offset((page-1)*per_page).limit(per_page).all()
	return items

@app.get("/analytics", response_model=schemas.AnalyticsSummary, dependencies=[Depends(require_auth)])
def get_analytics(db: Session = Depends(get_db)):
	ph, pd, md, ad = crud.counts(db)
	# Return the canonical AnalyticsSummary but also include frontend-friendly keys
	summary = schemas.AnalyticsSummary(
		probes_last_hour=ph,
		probes_last_day=pd,
		malicious_devices=md,
		active_devices=ad,
	)
	# Build JSON-friendly dict including aliases expected by frontend
	return {
		"probes_last_hour": ph,
		"probes_last_day": pd,
		"malicious_devices": md,
		"active_devices": ad,
		# Frontend aliases
		"total_probes": pd,
		"active_probes": ph,
		"total_clients": ad,
		"active_clients": ad,
		"threat_levels": {"low": 0, "medium": 0, "high": md},
	}

@app.get("/analytics/series", dependencies=[Depends(require_auth)])
def analytics_series(db: Session = Depends(get_db)):
	from datetime import datetime, timedelta
	now = datetime.utcnow()
	# Probes hourly last 24h
	hour_buckets = [(now - timedelta(hours=i)).replace(minute=0, second=0, microsecond=0) for i in range(23, -1, -1)]
	hour_counts = {b: 0 for b in hour_buckets}
	probes = db.query(models.Probe).filter(models.Probe.timestamp >= hour_buckets[0]).all()
	for p in probes:
		b = p.timestamp.replace(minute=0, second=0, microsecond=0)
		if b in hour_counts:
			hour_counts[b] += 1
	probes_hourly = [{"t": b.isoformat(), "v": hour_counts[b]} for b in hour_buckets]
	# Alerts hourly by severity last 24h
	sev_counts: dict[str, dict[datetime, int]] = {"red": {b:0 for b in hour_buckets}, "yellow": {b:0 for b in hour_buckets}, "low": {b:0 for b in hour_buckets}}
	alerts = db.query(models.Alert).filter(models.Alert.timestamp >= hour_buckets[0]).all()
	for a in alerts:
		b = a.timestamp.replace(minute=0, second=0, microsecond=0)
		sev = (a.severity or 'low').lower()
		if sev in sev_counts and b in sev_counts[sev]:
			sev_counts[sev][b] += 1
	alerts_hourly = {k: [{"t": b.isoformat(), "v": sev_counts[k][b]} for b in hour_buckets] for k in sev_counts}
	# Top vendors (devices table)
	vendors = Counter([d.vendor or 'Unknown' for d in db.query(models.Device).all()])
	top_vendors = vendors.most_common(10)
	return {"probes_hourly": probes_hourly, "alerts_hourly": alerts_hourly, "top_vendors": top_vendors}

@app.post("/ml/retrain", dependencies=[Depends(require_auth)])
def retrain(db: Session = Depends(get_db)):
	ok = anomaly_service.retrain(db)
	return {"trained": ok}


@app.get("/ml/status", dependencies=[Depends(require_auth)])
def ml_status():
	"""Return ML model status including whether model exists, contamination and last_trained timestamp."""
	info = {
		"model_exists": False,
		"contamination": getattr(anomaly_service, 'contamination', None),
		"last_trained": None,
	}
	try:
		if os.path.exists(MODEL_PATH:=os.path.join(os.path.dirname(__file__), 'data', 'model_isoforest.joblib')):
			info['model_exists'] = True
		# read meta file if present
		meta_path = os.path.join(os.path.dirname(__file__), 'data', 'model_isoforest.joblib.meta')
		if os.path.exists(meta_path):
			try:
				with open(meta_path, 'r') as f:
					import json

					meta = json.load(f)
					info['last_trained'] = meta.get('last_trained')
					info['contamination'] = meta.get('contamination', info['contamination'])
			except Exception:
				pass
	except Exception:
		pass
	return info

# --- Settings endpoints ---
@app.get("/settings", response_model=schemas.Settings, dependencies=[Depends(require_auth)])
def get_settings(db: Session = Depends(get_db)):
	s = db.query(models.Settings).first()
	if not s:
		s = models.Settings()
		db.add(s)
		db.commit()
		db.refresh(s)
	return schemas.Settings(
		anomaly_yellow=s.anomaly_yellow,
		anomaly_red=s.anomaly_red,
		retrain_interval_sec=s.retrain_interval_sec,
		anomaly_contamination=s.anomaly_contamination,
	)

@app.post("/settings", response_model=schemas.Settings, dependencies=[Depends(require_auth)])
def update_settings(body: schemas.Settings, db: Session = Depends(get_db)):
	s = db.query(models.Settings).first()
	if not s:
		s = models.Settings()
	# sanitize anomaly_contamination specifically
	bd = body.model_dump()
	if 'anomaly_contamination' in bd:
		s.anomaly_contamination = _normalize_contamination(bd['anomaly_contamination'])
	# apply other settings
	for k, v in bd.items():
		if k == 'anomaly_contamination':
			continue
		setattr(s, k, v)
	db.add(s)
	db.commit()
	return body

# --- Device management ---
@app.post("/devices/{device_id}/blacklist", dependencies=[Depends(require_auth)])
def blacklist_device(device_id: int, db: Session = Depends(get_db)):
	dev = db.query(models.Device).filter(models.Device.id == device_id).first()
	if not dev:
		raise HTTPException(status_code=404, detail="Not found")
	dev.blacklisted = True
	db.add(dev)
	db.commit()
	return {"ok": True}

@app.post("/devices/{device_id}/whitelist", dependencies=[Depends(require_auth)])
def whitelist_device(device_id: int, db: Session = Depends(get_db)):
	dev = db.query(models.Device).filter(models.Device.id == device_id).first()
	if not dev:
		raise HTTPException(status_code=404, detail="Not found")
	dev.blacklisted = False
	db.add(dev)
	db.commit()
	return {"ok": True}

@app.patch("/devices/{device_id}", dependencies=[Depends(require_auth)])
def update_device(device_id: int, body: dict, db: Session = Depends(get_db)):
	dev = db.query(models.Device).filter(models.Device.id == device_id).first()
	if not dev:
		raise HTTPException(status_code=404, detail="Not found")
	if 'notes' in body:
		dev.notes = str(body['notes'])
	if 'status' in body:
		dev.status = str(body['status'])
	db.add(dev)
	db.commit()
	return {"ok": True}

@app.post("/devices/{device_id}/geo", dependencies=[Depends(require_auth)])
def set_device_geo(device_id: int, body: dict, db: Session = Depends(get_db)):
	lat = body.get('latitude'); lon = body.get('longitude')
	dev = db.query(models.Device).filter(models.Device.id == device_id).first()
	if not dev:
		raise HTTPException(status_code=404, detail="Not found")
	dev.latitude = float(lat) if lat is not None else None
	dev.longitude = float(lon) if lon is not None else None
	db.add(dev)
	db.commit()
	return {"ok": True}

@app.get("/geo/devices", dependencies=[Depends(require_auth)])
def geo_devices(db: Session = Depends(get_db)):
	features = []
	for d in db.query(models.Device).filter(models.Device.latitude.isnot(None), models.Device.longitude.isnot(None)).all():
		features.append({
			"type": "Feature",
			"geometry": {"type": "Point", "coordinates": [d.longitude, d.latitude]},
			"properties": {"id": d.id, "mac": d.mac, "vendor": d.vendor, "score": d.suspicion_score}
		})
	return {"type": "FeatureCollection", "features": features}


def _parse_hostapd_interface():
	# Try to find interface from ap/hostapd.conf
	try:
		root = Path(__file__).resolve().parent.parent
		conf = root.parent / 'ap' / 'hostapd.conf'
		if conf.exists():
			for line in conf.read_text().splitlines():
				line = line.strip()
				if line.startswith('interface='):
					return line.split('=', 1)[1].strip()
	except Exception:
		pass
	# Fallback to common default
	return os.environ.get('AP_IFACE', 'wlan0')


def _dnsmasq_leases_path():
	# Try to find lease file from ap/dnsmasq.conf or default
	try:
		root = Path(__file__).resolve().parent.parent
		conf = root.parent / 'ap' / 'dnsmasq.conf'
		if conf.exists():
			for line in conf.read_text().splitlines():
				line = line.strip()
				if line.startswith('dhcp-leasefile='):
					return line.split('=', 1)[1].strip()
	except Exception:
		pass
	return '/var/lib/misc/dnsmasq.leases'


def _parse_hostapd_cli(iface: str) -> list:
	# Use hostapd_cli to list stations with details
	cmd = shutil.which('hostapd_cli')
	if not cmd:
		return []
	try:
		output = subprocess.check_output([cmd, '-i', iface, 'all_sta'], stderr=subprocess.DEVNULL, timeout=3, text=True)
		out = []
		block = {}
		for line in output.splitlines():
			line = line.strip()
			if not line:
				if block:
					out.append(block)
					block = {}
				continue
			if line.startswith('Station '):
				parts = line.split()
				mac = parts[1]
				block = {'mac': mac, 'iface': iface}
				continue
			if '=' in line and block is not None:
				k, v = line.split('=', 1)
				block[k.strip()] = v.strip()
		if block:
			out.append(block)
		return out
	except Exception:
		return []


def _parse_iw(iface: str) -> list:
	cmd = shutil.which('iw')
	if not cmd:
		return []
	try:
		output = subprocess.check_output([cmd, 'dev', iface, 'station', 'dump'], stderr=subprocess.DEVNULL, timeout=3, text=True)
		out = []
		block = {}
		for line in output.splitlines():
			line = line.strip()
			if not line:
				if block:
					out.append(block)
					block = {}
				continue
			if line.startswith('Station '):
				parts = line.split()
				mac = parts[1]
				block = {'mac': mac, 'iface': iface}
				continue
			if ':' in line and block is not None:
				# e.g., signal: -44 dBm
				k, v = line.split(':', 1)
				block[k.strip()] = v.strip()
		if block:
			out.append(block)
		return out
	except Exception:
		return []


def _parse_dnsmasq_leases(leasefile: str) -> list:
	try:
		p = Path(leasefile)
		if not p.exists():
			return []
		out = []
		for line in p.read_text().splitlines():
			if not line.strip():
				continue
			parts = line.split()
			if len(parts) < 4:
				continue
			expiry = int(parts[0])
			mac = parts[1]
			ip = parts[2]
			hostname = parts[3]
			out.append({'mac': mac, 'ip': ip, 'hostname': hostname, 'lease_expiry': expiry})
		return out
	except Exception:
		return []


@app.get('/ap/clients', dependencies=[Depends(require_auth)])
def ap_clients(db: Session = Depends(get_db)):
	iface = _parse_hostapd_interface()
	clients = []
	# Try hostapd_cli
	try:
		stas = _parse_hostapd_cli(iface)
		if not stas:
			stas = _parse_iw(iface)
		for s in stas:
			mac = s.get('mac')
			ip = s.get('ip') or None
			hostname = s.get('hostname') or None
			signal = None
			if 'signal' in s:
				try:
					signal = int(s['signal'].split()[0])
				except Exception:
					pass
			# add vendor via lookup (fast local map)
			vendor_name = lookup_vendor(mac)
			# see if device exists in DB
			dev = db.query(models.Device).filter(models.Device.mac == mac).first()
			clients.append({'mac': mac, 'ip': ip, 'hostname': hostname, 'signal': signal, 'vendor': vendor_name, 'device_id': dev.id if dev else None, 'iface': iface})
	except Exception:
		pass
	if not clients:
		leasefile = _dnsmasq_leases_path()
		leases = _parse_dnsmasq_leases(leasefile)
		for l in leases:
			mac = l.get('mac')
			ip = l.get('ip')
			hostname = l.get('hostname')
			vendor_name = lookup_vendor(mac)
			dev = db.query(models.Device).filter(models.Device.mac == mac).first()
			clients.append({'mac': mac, 'ip': ip, 'hostname': hostname, 'signal': None, 'vendor': vendor_name, 'device_id': dev.id if dev else None, 'lease_expiry': l.get('lease_expiry')})
	return clients

# --- CSV export ---
@app.get("/export/devices.csv")
def export_devices(db: Session = Depends(get_db), authorization: Optional[str] = Header(default=None, alias="Authorization"), token: Optional[str] = Query(default=None)):
	# Allow either Authorization header or token query param for downloads
	if not _authorize_request(authorization, token):
		raise HTTPException(status_code=401, detail="Unauthorized")
	output = StringIO()
	writer = csv.writer(output)
	writer.writerow(["id","mac","vendor","device_type","status","last_seen","suspicion_score","blacklisted"]) 
	for d in db.query(models.Device).all():
		writer.writerow([d.id,d.mac,d.vendor or '',d.device_type or '',d.status or '',d.last_seen.isoformat() if d.last_seen else '',f"{d.suspicion_score:.2f}",int(d.blacklisted)])
	return app.response_class(content=output.getvalue(), media_type="text/csv")

@app.get("/export/probes.csv", dependencies=[Depends(require_auth)])
def export_probes(limit: int = 1000, db: Session = Depends(get_db)):
	output = StringIO()
	writer = csv.writer(output)
	writer.writerow(["id","device_id","ssid_probe","timestamp","rssi"]) 
	for p in db.query(models.Probe).order_by(models.Probe.timestamp.desc()).limit(limit).all():
		writer.writerow([p.id,p.device_id,p.ssid_probe or '',p.timestamp.isoformat() if p.timestamp else '',p.rssi if p.rssi is not None else ''])
	return app.response_class(content=output.getvalue(), media_type="text/csv")

@app.post("/ingest/alert")
async def ingest_alert(
	payload: dict = Body(...),
	db: Session = Depends(get_db),
	x_ingest_token: Optional[str] = Header(default=None, alias="X-Ingest-Token"),
	_ = Depends(require_rate_limit),
):
	check_ingest(x_ingest_token)
	mac = str(payload.get("mac", ""))
	device = crud.get_or_create_device_by_mac(db, mac) if mac else None
	type_ = str(payload.get("type", "event"))
	severity = str(payload.get("severity", "low"))
	message = str(payload.get("message", ""))
	crud.create_alert(db, device.id if device else None, type_, severity, message)
	return {"ok": True}

@app.get("/export/alerts.csv")
def export_alerts(limit: int = 1000, db: Session = Depends(get_db), authorization: Optional[str] = Header(default=None, alias="Authorization"), token: Optional[str] = Query(default=None)):
	if not _authorize_request(authorization, token):
		raise HTTPException(status_code=401, detail="Unauthorized")
	output = StringIO()
	writer = csv.writer(output)
	writer.writerow(["id","device_id","type","severity","message","timestamp"]) 
	for a in db.query(models.Alert).order_by(models.Alert.timestamp.desc()).limit(limit).all():
		writer.writerow([a.id,a.device_id or '',a.type,a.severity,a.message,a.timestamp.isoformat() if a.timestamp else ''])
	return app.response_class(content=output.getvalue(), media_type="text/csv")

@app.get("/devices/{device_id}/probes", response_model=List[schemas.Probe], dependencies=[Depends(require_auth)])
def device_probes(device_id: int, db: Session = Depends(get_db), page: int = Query(default=1, ge=1), per_page: int = Query(default=50, ge=1, le=1000)):
	query = db.query(models.Probe).filter(models.Probe.device_id == device_id)
	items = query.order_by(models.Probe.timestamp.desc()).offset((page-1)*per_page).limit(per_page).all()
	return items

@app.get("/devices/{device_id}/alerts", response_model=List[schemas.Alert], dependencies=[Depends(require_auth)])
def device_alerts(device_id: int, db: Session = Depends(get_db), page: int = Query(default=1, ge=1), per_page: int = Query(default=100, ge=1, le=1000)):
	query = db.query(models.Alert).filter(models.Alert.device_id == device_id)
	items = query.order_by(models.Alert.timestamp.desc()).offset((page-1)*per_page).limit(per_page).all()
	return items
