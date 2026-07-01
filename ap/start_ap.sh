#!/usr/bin/env bash
# Helper script to create a fake AP interface, start hostapd and dnsmasq.
# Run as root on Kali. Adjust interfaces and PID paths as needed.

set -euo pipefail

IFACE_PHY="wlan0"       # physical interface
IFACE_AP="ap0"     # virtual AP interface

HOSTAPD_CONF="$(dirname "$0")/hostapd.conf"
DNSMASQ_CONF="$(dirname "$0")/dnsmasq.conf"

echo "Creating AP interface $IFACE_AP from $IFACE_PHY"
ip link set $IFACE_PHY down || true
iw dev $IFACE_PHY interface add $IFACE_AP type __ap || true
ip link set $IFACE_AP up
ip addr add 192.168.50.1/24 dev $IFACE_AP || true

echo "Starting hostapd..."
nohup hostapd "$HOSTAPD_CONF" > /var/log/hostapd_honeypot.log 2>&1 &
HOSTAPD_PID=$!
echo $HOSTAPD_PID > /var/run/hostapd_honeypot.pid

echo "Starting dnsmasq..."
nohup dnsmasq --conf-file="$DNSMASQ_CONF" > /var/log/dnsmasq_honeypot.log 2>&1 &
DNSMASQ_PID=$!
echo $DNSMASQ_PID > /var/run/dnsmasq_honeypot.pid

echo "AP started. hostapd PID=$HOSTAPD_PID dnsmasq PID=$DNSMASQ_PID"
echo "Logs: /var/log/hostapd_honeypot.log and /var/log/dnsmasq_honeypot.log"
