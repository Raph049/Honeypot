#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ENV_FILE="$ROOT_DIR/.env"
if [[ -f "$ENV_FILE" ]]; then
	# shellcheck disable=SC1090
	source "$ENV_FILE"
fi

AP_IFACE=${AP_IFACE:-wlan0}
CAP_IFACE_RAW=${CAP_IFACE:-wlan0}
CAP_IFACE_MON=${CAP_IFACE_MON:-${CAP_IFACE_RAW}mon}
GATEWAY_IP=${GATEWAY_IP:-10.0.0.1}

# Set monitor mode for capture interface
if command -v airmon-ng >/dev/null 2>&1; then
	sudo airmon-ng start "$CAP_IFACE_RAW" || true
else
	sudo ip link set "$CAP_IFACE_RAW" down || true
	sudo iw dev "$CAP_IFACE_RAW" set type monitor || true
	sudo ip link set "$CAP_IFACE_RAW" up || true
fi

echo "Monitor mode on: $CAP_IFACE_MON (or $CAP_IFACE_RAW if tool not available)"

# Configure AP interface IP
sudo ip link set "$AP_IFACE" down || true
sudo ip addr flush dev "$AP_IFACE" || true
sudo ip link set "$AP_IFACE" up || true
sudo ip addr add "$GATEWAY_IP/24" dev "$AP_IFACE" || true

# Start AP and capture
sudo bash "$ROOT_DIR/ap/start_ap.sh" &
bash "$ROOT_DIR/capture/run_capture.sh" &

wait
