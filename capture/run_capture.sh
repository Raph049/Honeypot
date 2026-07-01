#!/usr/bin/env bash
# Minimal run script: create monitor interface (mon0 by default) and run capture
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT_DIR=$(cd "$SCRIPT_DIR/.." && pwd)
ENV_FILE="$ROOT_DIR/.env"

if [[ -f "$ENV_FILE" ]]; then
	# shellcheck disable=SC1090
	source "$ENV_FILE"
fi

# Defaults
IFACE_PHY=${IFACE_PHY:-wlan0}
MON_IFACE=${MON_IFACE:-mon0}
CAP_IFACE=${CAP_IFACE:-$MON_IFACE}
BACKEND_URL=${BACKEND_URL:-http://127.0.0.1:8000}

echo "Creating monitor interface '$MON_IFACE' on physical iface '$IFACE_PHY'"

# Bring physical iface down briefly to create monitor interface
ip link set "$IFACE_PHY" down || true

# Create monitor interface (safe to re-run)
iw dev "$IFACE_PHY" interface add "$MON_IFACE" type monitor || true

# Bring monitor iface up
ip link set "$MON_IFACE" up || true
ip link set "$IFACE_PHY" up || true

echo "Monitor interface ready: $MON_IFACE"

# Run capture from venv (assumes venv exists and requirements installed)
cd "$SCRIPT_DIR"
if [[ ! -x venv/bin/python3 ]]; then
	echo "Virtualenv not found or venv/bin/python3 missing. Create venv and install requirements:"
	echo "  cd $SCRIPT_DIR && python3 -m venv venv && venv/bin/pip install -r requirements.txt"
	exit 1
fi

export BACKEND_URL
export CAP_IFACE

echo "Starting capture on $CAP_IFACE -> $BACKEND_URL"
venv/bin/python3 capture.py
