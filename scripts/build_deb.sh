#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=${VERSION:-0.1.0}
PKGNAME=wifi-honeypot
BUILD_DIR="$ROOT/.build-deb"
INSTALL_PREFIX="/opt/$PKGNAME"

rm -rf "$BUILD_DIR" && mkdir -p "$BUILD_DIR$INSTALL_PREFIX"

# Copy repo into /opt
rsync -a --exclude ".venv" --exclude ".git" --exclude "*.pyc" --exclude "__pycache__" "$ROOT/" "$BUILD_DIR$INSTALL_PREFIX/"

# Systemd units
mkdir -p "$BUILD_DIR/etc/systemd/system"
cat > "$BUILD_DIR/etc/systemd/system/honeypot-backend.service" <<EOF
[Unit]
Description=Wifi Honeypot - backend
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_PREFIX
EnvironmentFile=$INSTALL_PREFIX/.env
ExecStart=$INSTALL_PREFIX/backend/start_backend.sh
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
EOF

cat > "$BUILD_DIR/etc/systemd/system/honeypot-ap.service" <<EOF
[Unit]
Description=Wifi Honeypot - AP
After=network-online.target NetworkManager.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_PREFIX
EnvironmentFile=$INSTALL_PREFIX/.env
ExecStart=/usr/bin/sudo $INSTALL_PREFIX/ap/start_ap.sh
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
EOF

cat > "$BUILD_DIR/etc/systemd/system/honeypot-capture.service" <<EOF
[Unit]
Description=Wifi Honeypot - capture
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_PREFIX
EnvironmentFile=$INSTALL_PREFIX/.env
ExecStart=$INSTALL_PREFIX/capture/run_capture.sh
Restart=always
RestartSec=2
User=root

[Install]
WantedBy=multi-user.target
EOF

# Control files
mkdir -p "$BUILD_DIR/DEBIAN"
cat > "$BUILD_DIR/DEBIAN/control" <<EOF
Package: $PKGNAME
Version: $VERSION
Section: misc
Priority: optional
Architecture: all
Maintainer: you <you@example.com>
Description: WiFi Honeypot (backend, AP scripts, capture, dashboard)
 Depends: python3, python3-venv, hostapd, dnsmasq
EOF

cat > "$BUILD_DIR/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
systemctl daemon-reload || true
systemctl enable honeypot-backend.service honeypot-ap.service honeypot-capture.service || true
exit 0
EOF
chmod 0755 "$BUILD_DIR/DEBIAN/postinst"

# Build .deb
OUTPUT="$ROOT/${PKGNAME}_${VERSION}.deb"
dpkg-deb --build "$BUILD_DIR" "$OUTPUT"
echo "Built deb: $OUTPUT"
