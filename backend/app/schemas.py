from datetime import datetime
from typing import Optional, List
from pydantic import BaseModel

class ProbeBase(BaseModel):
	device_mac: str
	ssid_probe: Optional[str] = None
	rssi: Optional[float] = None
	raw_frame: Optional[str] = None
	timestamp: Optional[datetime] = None

class ProbeCreate(ProbeBase):
	pass

class Probe(ProbeBase):
	id: int
	device_id: int

	class Config:
		from_attributes = True

class DeviceBase(BaseModel):
	mac: str
	vendor: Optional[str] = None
	device_type: Optional[str] = None
	status: Optional[str] = None
	notes: Optional[str] = None
	latitude: Optional[float] = None
	longitude: Optional[float] = None

class DeviceCreate(DeviceBase):
	pass

class Device(DeviceBase):
	id: int
	last_seen: datetime
	suspicion_score: float
	blacklisted: bool

	class Config:
		from_attributes = True

class AlertBase(BaseModel):
	device_id: Optional[int] = None
	type: str
	severity: str = "low"
	message: str

class AlertCreate(AlertBase):
	pass

class Alert(BaseModel):
	id: int
	device_id: Optional[int]
	type: str
	severity: str
	message: str
	timestamp: datetime

	class Config:
		from_attributes = True

class AnalyticsSummary(BaseModel):
	probes_last_hour: int
	probes_last_day: int
	malicious_devices: int
	active_devices: int

class Page(BaseModel):
	items: list
	total: int
	page: int
	per_page: int

class Settings(BaseModel):
	anomaly_yellow: float = 0.7
	anomaly_red: float = 0.9
	retrain_interval_sec: int = 300
	anomaly_contamination: float = 0.05
