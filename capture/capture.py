#!/usr/bin/env python3
import os
import time
import requests
from scapy.all import sniff, Dot11
from datetime import datetime, timezone
import threading
import subprocess
import time

BACKEND_URL = os.environ.get("BACKEND_URL", "http://127.0.0.1:8000")
CAP_IFACE = os.environ.get("CAP_IFACE", "mon0")
VENDOR_MAP = {}
INGEST_TOKEN = os.environ.get("INGEST_TOKEN", "")

SESSION = requests.Session()
DEBUG = os.environ.get("DEBUG_CAPTURE", "1") in ("1", "true", "yes")
CHANNEL_HOP = os.environ.get("CHANNEL_HOP", "0") in ("1", "true", "yes")
HOP_INTERVAL = int(os.environ.get("CHANNEL_HOP_INTERVAL", "5"))
HOP_CHANNELS = [1,6,11]

def oui_lookup(mac: str) -> str:
	# Very basic vendor from OUI (first 3 bytes); extend as needed
	prefix = mac.upper().replace(":", "")[0:6]
	return VENDOR_MAP.get(prefix, "Unknown")


def handle_packet(pkt):
	if pkt.haslayer(Dot11):
		d = pkt.getlayer(Dot11)
		# Probe Request subtype 4
		if d.type == 0 and d.subtype == 4:
			mac = d.addr2 or d.addr1 or ""
			if not mac:
				return
			ssid = None
			# Extract SSID from information elements if present
			elt = pkt.getlayer(Dot11).payload
			# Best-effort SSID extraction
			try:
				ssid = pkt.info.decode(errors="ignore") if hasattr(pkt, 'info') else None
			except Exception:
				ssid = None
			rssi = getattr(pkt, 'dBm_AntSignal', None)
			raw_hex = bytes(pkt).hex()
			payload = {
				"device_mac": mac,
				"ssid_probe": ssid,
				"rssi": float(rssi) if rssi is not None else None,
				"raw_frame": raw_hex,
				"timestamp": datetime.now(timezone.utc).isoformat(),
			}
			# Debug: print detected probe
			if DEBUG:
				print(f"[capture] Detected probe: mac={mac} ssid={ssid!r} rssi={rssi}")
			try:
				headers = {}
				if INGEST_TOKEN:
					headers['X-Ingest-Token'] = INGEST_TOKEN
				resp = SESSION.post(f"{BACKEND_URL}/probes", json=payload, headers=headers, timeout=5)
				if DEBUG:
					try:
						text = resp.text
					except Exception:
						text = '<unreadable response body>'
					print(f"[capture] POST /probes -> status={resp.status_code} body={text}")
			except Exception as e:
				# Print exception so user can see why posts fail (network, connection refused, etc.)
				print(f"[capture] ERROR posting probe: {e}")


def check_interface():
	try:
		from scapy.interfaces import get_if_list
		interfaces = get_if_list()
		if CAP_IFACE not in interfaces:
			print(f"Error: Interface {CAP_IFACE} not found!")
			print(f"Available interfaces: {', '.join(interfaces)}")
			return False
		return True
	except Exception as e:
		print(f"Error checking interface: {e}")
		return False

def main():
	if os.geteuid() != 0:
		print("Error: This script must be run as root (sudo)")
		return
	
	if not check_interface():
		return

	# Optional channel hopping helper to increase capture coverage
	if CHANNEL_HOP:
		def hopper():
			idx = 0
			while True:
				try:
					ch = HOP_CHANNELS[idx % len(HOP_CHANNELS)]
					# Use iw to set channel on the monitor interface
					subprocess.run(["iw", "dev", CAP_IFACE, "set", "channel", str(ch)], check=False)
					if DEBUG:
						print(f"[capture] Hopped {CAP_IFACE} to channel {ch}")
					idx += 1
					time.sleep(HOP_INTERVAL)
				except Exception as e:
					if DEBUG:
						print(f"[capture] Channel hopper error: {e}")
					time.sleep(HOP_INTERVAL)

		t = threading.Thread(target=hopper, daemon=True)
		t.start()

	print(f"Sniffing on {CAP_IFACE}, posting to {BACKEND_URL}")
	try:
		sniff(iface=CAP_IFACE, prn=handle_packet, store=False)
	except KeyboardInterrupt:
		print("\nSniffing stopped by user")
	except Exception as e:
		print(f"Error during sniffing: {e}")

if __name__ == "__main__":
    main()
