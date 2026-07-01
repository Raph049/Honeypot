#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

kill_if_exists() {
	local f="$1"
	if [[ -f "$f" ]]; then
		PID=$(cat "$f" || true)
		if [[ -n "${PID:-}" ]]; then
			kill "$PID" || true
		fi
		rm -f "$f"
	fi
}

kill_if_exists "$ROOT_DIR/.pids_backend"
kill_if_exists "$ROOT_DIR/.pids_capture"

# AP started via hostapd/dnsmasq; best-effort stop
sudo pkill dnsmasq || true
sudo pkill hostapd || true

echo "Stopped all components."
