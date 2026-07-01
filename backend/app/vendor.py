import os
from typing import Dict

OUI_PATH = os.environ.get("OUI_PATH", os.path.join(os.path.dirname(__file__), "data", "oui.csv"))
_vendor_map: Dict[str, str] = {}


def load_vendor_map_from_csv(csv_text: str) -> None:
	global _vendor_map
	vendor: Dict[str, str] = {}
	for line in csv_text.splitlines():
		line = line.strip()
		if not line or line.startswith('#'):
			continue
		# Accept formats: "A1B2C3,Vendor Name" or "A1-B2-C3,Vendor"
		parts = [p.strip() for p in line.replace('-', '').split(',')]
		if len(parts) < 2:
			continue
		prefix = parts[0].upper().replace(':', '')[:6]
		name = ','.join(parts[1:]).strip()
		if len(prefix) == 6 and name:
			vendor[prefix] = name
	_vendor_map = vendor


def load_vendor_map_from_file() -> None:
	if not os.path.isfile(OUI_PATH):
		return
	with open(OUI_PATH, 'r', encoding='utf-8', errors='ignore') as f:
		load_vendor_map_from_csv(f.read())


def save_vendor_map_to_file(csv_text: str) -> None:
	os.makedirs(os.path.dirname(OUI_PATH), exist_ok=True)
	with open(OUI_PATH, 'w', encoding='utf-8') as f:
		f.write(csv_text)


def lookup_vendor(mac: str) -> str:
	if not mac:
		return "Unknown"
	key = mac.upper().replace(':', '').replace('-', '')[:6]
	return _vendor_map.get(key, "Unknown")

# Load on import
load_vendor_map_from_file()
