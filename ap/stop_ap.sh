#!/usr/bin/env bash
# Stop hostapd/dnsmasq and remove AP interface

set -euo pipefail

IFACE_AP="ap0"

echo "Stopping hostapd and dnsmasq if running..."
[ -f /var/run/hostapd_honeypot.pid ] && kill "$(cat /var/run/hostapd_honeypot.pid)" || true
[ -f /var/run/dnsmasq_honeypot.pid ] && kill "$(cat /var/run/dnsmasq_honeypot.pid)" || true

sleep 1
echo "Removing AP interface $IFACE_AP"
ip link set $IFACE_AP down || true
iw dev $IFACE_AP del || true

echo "Stopped."
