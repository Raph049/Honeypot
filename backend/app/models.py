from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Float, Text, Boolean
from sqlalchemy.orm import relationship
from datetime import datetime
from .db import Base

class Device(Base):
	__tablename__ = "devices"

	id = Column(Integer, primary_key=True, index=True)
	mac = Column(String(32), unique=True, index=True, nullable=False)
	vendor = Column(String(128), nullable=True)
	device_type = Column(String(64), nullable=True)
	status = Column(String(32), default="unknown")
	last_seen = Column(DateTime, default=datetime.utcnow)
	suspicion_score = Column(Float, default=0.0)
	blacklisted = Column(Boolean, default=False)
	notes = Column(Text, nullable=True)
	latitude = Column(Float, nullable=True)
	longitude = Column(Float, nullable=True)

	probes = relationship("Probe", back_populates="device", cascade="all, delete-orphan")
	alerts = relationship("Alert", back_populates="device", cascade="all, delete-orphan")

class Probe(Base):
	__tablename__ = "probes"

	id = Column(Integer, primary_key=True, index=True)
	device_id = Column(Integer, ForeignKey("devices.id"), index=True, nullable=False)
	ssid_probe = Column(String(64), nullable=True)
	timestamp = Column(DateTime, default=datetime.utcnow, index=True)
	rssi = Column(Float, nullable=True)
	raw_frame = Column(Text, nullable=True)

	device = relationship("Device", back_populates="probes")

class Alert(Base):
	__tablename__ = "alerts"

	id = Column(Integer, primary_key=True, index=True)
	device_id = Column(Integer, ForeignKey("devices.id"), index=True, nullable=True)
	type = Column(String(64), nullable=False)
	severity = Column(String(16), default="low")
	message = Column(Text, nullable=False)
	timestamp = Column(DateTime, default=datetime.utcnow, index=True)

	device = relationship("Device", back_populates="alerts")

class Settings(Base):
	__tablename__ = "settings"

	id = Column(Integer, primary_key=True, index=True)
	anomaly_yellow = Column(Float, default=0.7)
	anomaly_red = Column(Float, default=0.9)
	retrain_interval_sec = Column(Integer, default=300)
	anomaly_contamination = Column(Float, default=0.05)
