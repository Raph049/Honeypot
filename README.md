# Wifi Honeypot - AP Setup (hostapd + dnsmasq)

## Prerequisites (Kali Linux)
- Wireless adapter that supports AP mode
- Packages:
  - hostapd
  - dnsmasq

Install:
```bash
sudo apt update
sudo apt install -y hostapd dnsmasq python3-venv
```

Stop system services to avoid conflicts (we use our own configs):
```bash
sudo systemctl stop hostapd || true
sudo systemctl stop dnsmasq || true
sudo systemctl disable hostapd || true
sudo systemctl disable dnsmasq || true
```

## Configure
1) Copy environment template and edit values:
```bash
cp .env.example .env
nano .env
```

2) Review default config templates in `ap/`:
- `ap/hostapd.conf` (base defaults; runtime templated)
- `ap/dnsmasq.conf` (reference defaults; runtime templated)

## Start the Access Point
```bash
cd ap
./start_ap.sh
```

- By default starts an OPEN network `AP_SSID` on channel `AP_CHANNEL`.
- If you want WPA2-PSK set `AP_OPEN=0` and define `AP_PSK` in `.env`.
- Optional internet sharing: set `ENABLE_NAT=1` and ensure `INTERNET_IFACE` is correct (e.g. `eth0`).

Stop services:
```bash
sudo pkill dnsmasq; sudo pkill hostapd
```

## Backend & Dashboard
```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
./start_backend.sh
```
- Dashboard at `http://127.0.0.1:8000/`
- Login with `ADMIN_USER` / `ADMIN_PASS` from `.env`

## Capture
```bash
cd capture
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
./run_capture.sh
```
- Set `CAP_IFACE` (e.g. `wlan0mon`) in `.env`
- If `INGEST_TOKEN` is set, capture sends `X-Ingest-Token`

## Notifications
- Slack: set `SLACK_WEBHOOK` in `.env`
- Email (SMTP): set `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `EMAIL_TO`, `EMAIL_FROM`

## Vendor OUI
- Put a CSV at `backend/app/data/oui.csv` or POST to `/vendor/oui` (auth required) with `{ "csv": "A1B2C3,Vendor Name\n..." }`.

## Map View & Heatmap
- Map shows devices with set latitude/longitude; Save location from device details.
- Heatmap: toggle using the button on the Map page; intensity reflects anomaly score.

## Wireless Bootstrap
```bash
cd scripts
./bootstrap_wireless.sh
```
- Attempts to set monitor mode for `CAP_IFACE` (or `${CAP_IFACE}mon` via `airmon-ng`).
- Configures `AP_IFACE` with gateway IP, then starts AP and capture.

## Orchestration
```bash
cd scripts
./start_all.sh
# later
./stop_all.sh
```

## Services (systemd)
```bash
cd scripts
./install_services.sh
sudo systemctl start honeypot-backend honeypot-ap honeypot-capture
# Enable at boot (already enabled by installer):
sudo systemctl enable honeypot-backend honeypot-ap honeypot-capture
# Check status
systemctl --no-pager status honeypot-backend honeypot-ap honeypot-capture
```

## Build Debian Package
```bash
cd scripts
./build_deb.sh
sudo apt install ./wifi-honeypot_0.1.0.deb
```

## UI Tips
- Use the search boxes on Devices/Activity; use severity filter on Alerts.
- Pagination controls (Prev/Next) are at the top of those sections.

## Monitor Mode & WSL Notes
- Enable monitor mode: `sudo ip link set wlan0 down && sudo iw dev wlan0 set type monitor && sudo ip link set wlan0 up` (or use `airmon-ng start wlan0` -> `wlan0mon`).
- On WSL: run backend and dashboard in WSL; use a separate Linux/Kali or USB Wi‑Fi on a Linux host for AP/capture.
