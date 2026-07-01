from typing import Optional, List, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import func, desc
from datetime import datetime, timedelta
from . import models

# Device helpers

def get_or_create_device_by_mac(db: Session, mac: str) -> models.Device:
	device = db.query(models.Device).filter(models.Device.mac == mac).first()
	if device is None:
		device = models.Device(mac=mac)
		db.add(device)
		db.commit()
		db.refresh(device)
	return device


def update_device_seen(db: Session, device: models.Device, vendor: Optional[str] = None, device_type: Optional[str] = None):
	updated = False
	if vendor and device.vendor != vendor:
		device.vendor = vendor
		updated = True
	if device_type and device.device_type != device_type:
		device.device_type = device_type
		updated = True
	device.last_seen = datetime.utcnow()
	if updated:
		db.add(device)
	db.commit()
	db.refresh(device)
	return device

# Probe helpers

def create_probe(db: Session, device_id: int, ssid_probe: Optional[str], rssi: Optional[float], raw_frame: Optional[str], timestamp: Optional[datetime] = None) -> models.Probe:
	probe = models.Probe(
		device_id=device_id,
		ssid_probe=ssid_probe,
		rssi=rssi,
		raw_frame=raw_frame,
		timestamp=timestamp or datetime.utcnow(),
	)
	db.add(probe)
	db.commit()
	db.refresh(probe)
	return probe

# Alert helpers

def create_alert(db: Session, device_id: Optional[int], type_: str, severity: str, message: str) -> models.Alert:
	alert = models.Alert(device_id=device_id, type=type_, severity=severity, message=message)
	db.add(alert)
	db.commit()
	db.refresh(alert)
	return alert

# Analytics

def counts(db: Session) -> Tuple[int, int, int, int]:
	now = datetime.utcnow()
	one_hour = now - timedelta(hours=1)
	one_day = now - timedelta(days=1)
	probes_hour = db.query(models.Probe).filter(models.Probe.timestamp >= one_hour).count()
	probes_day = db.query(models.Probe).filter(models.Probe.timestamp >= one_day).count()
	malicious_devices = db.query(models.Device).filter(models.Device.suspicion_score >= 0.8).count()
	active_devices = db.query(models.Device).filter(models.Device.last_seen >= one_hour).count()
	return probes_hour, probes_day, malicious_devices, active_devices


def recent_activity(db: Session, limit: int = 50) -> List[models.Probe]:
	return (
		db.query(models.Probe)
		.order_by(desc(models.Probe.timestamp))
		.limit(limit)
		.all()
	)
