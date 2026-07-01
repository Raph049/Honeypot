# AP configuration and scripts

Files
- `hostapd.conf` — hostapd config for an open SSID `Honeypot_Open`. Uses `wlan0_ap` as the AP interface by default.
- `dnsmasq.conf` — dnsmasq config for DHCP and DNS sinkhole; logs to `/var/log/dnsmasq.log`.
- `start_ap.sh` / `stop_ap.sh` — helper scripts to create the virtual interface, start/stop services. Must be run as root.

Notes
- The scripts assume `hostapd` and `dnsmasq` are installed and that your physical adapter supports AP mode.
- The `start_ap.sh` script uses `iw dev <phy> interface add ... type __ap` to create the virtual AP interface; on some drivers the command may differ.
- The DNS sinkhole uses `address=/#/192.168.50.1` to return the AP IP for all upstream names; adapt as needed.

Security & Law
- Only run on networks and hardware you control. This project records metadata only and is intended for defensive research.
