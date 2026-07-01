sudo apt-get install aircrack-ng#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ENV_FILE="$ROOT_DIR/.env"
if [[ -f "$ENV_FILE" ]]; then
	# shellcheck disable=SC1090
	source "$ENV_FILE"
fi

# Start backend
bash "$ROOT_DIR/backend/start_backend.sh" &
BACKEND_PID=$!
echo "Backend started (PID $BACKEND_PID)"

# Start AP (requires sudo)
sudo bash "$ROOT_DIR/ap/start_ap.sh" &
AP_PID=$!
echo "AP starting (PID $AP_PID)"

# Start capture
bash "$ROOT_DIR/capture/run_capture.sh" &
CAP_PID=$!
echo "Capture started (PID $CAP_PID)"

echo $BACKEND_PID > "$ROOT_DIR/.pids_backend"
echo $AP_PID > "$ROOT_DIR/.pids_ap"
echo $CAP_PID > "$ROOT_DIR/.pids_capture"

echo "All components started."
