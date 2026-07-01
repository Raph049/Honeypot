#!/usr/bin/env bash
set -euo pipefail

REPO_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
ENV_FILE="$REPO_DIR/.env"

if [[ ! -f "$ENV_FILE" ]]; then
	echo "Missing $ENV_FILE. Create it first (cp .env.example .env)." >&2
	exit 1
fi

SVC_DIR="/etc/systemd/system"

make_unit(){
	local name="$1"; shift
	local exec="$1"; shift
	local after="$1"; shift || true
	cat <<EOF | sudo tee "$SVC_DIR/$name.service" >/dev/null
[Unit]
Description=Wifi Honeypot - $name
After=network-online.target $after
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$REPO_DIR
EnvironmentFile=$ENV_FILE
ExecStart=$exec
Restart=always
RestartSec=2
User=$USER

[Install]
WantedBy=multi-user.target
EOF
}

make_unit "honeypot-backend" "$REPO_DIR/backend/start_backend.sh" ""
make_unit "honeypot-ap" "sudo $REPO_DIR/ap/start_ap.sh" "NetworkManager.service"
make_unit "honeypot-capture" "$REPO_DIR/capture/run_capture.sh" ""

sudo systemctl daemon-reload
sudo systemctl enable honeypot-backend.service honeypot-ap.service honeypot-capture.service

echo "Services installed. Start with:"
echo "  sudo systemctl start honeypot-backend honeypot-ap honeypot-capture"
echo "Check status:"
echo "  systemctl --no-pager status honeypot-backend honeypot-ap honeypot-capture"
