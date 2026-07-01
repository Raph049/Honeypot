#!/usr/bin/env bash
set -euo pipefail

IFACE=${CAP_IFACE:-wlan0mon}
OUT=${OUT_DIR:-/tmp}/airodump
mkdir -p "$(dirname "$OUT")"
exec airodump-ng --write-interval 1 --output-format csv -w "$OUT" "$IFACE"
