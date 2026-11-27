#!/usr/bin/env bash
# Generate a systemd unit for a NEW standalone installation.
set -Eeuo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
if [ "$(id -u)" -ne 0 ]; then
  echo "Run with sudo: sudo bash install-service.sh" >&2
  exit 1
fi
if [ ! -x "$HERE/.venv/bin/python" ] || [ ! -f "$HERE/.env" ]; then
  echo "Missing .venv or .env in $HERE" >&2; exit 1
fi
UNIT=/etc/systemd/system/pasarguard-ip-guard.service
if [ -f "$UNIT" ]; then
  echo "Existing unit found: $UNIT. Not overwriting." >&2; exit 1
fi
APP_USER="$(stat -c %U "$HERE/bot.py")"
case "$HERE" in
  /|*[[:space:][:cntrl:]]*|*%*|*\\*|*\"*|*\'*) echo "Invalid install directory for systemd" >&2; exit 1;;
esac
[ "$APP_USER" != UNKNOWN ] || { echo "Cannot resolve the service account" >&2; exit 1; }
cat > "$UNIT" <<EOF
[Unit]
Description=PasarGuard IP Guard Telegram Bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$HERE
ExecStart=$HERE/.venv/bin/python $HERE/bot.py
Restart=on-failure
RestartSec=10
UMask=0077
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now pasarguard-ip-guard
systemctl --no-pager status pasarguard-ip-guard
