#!/usr/bin/env bash
# Safely upgrade a previous PasarGuard IP Guard installation.
set -Eeuo pipefail
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET_DIR="${1:-/root/pasarguard-ip-guard}"
SERVICE="pasarguard-ip-guard"
TARGET_DIR="$(realpath -m "$TARGET_DIR")"
if [ "$SOURCE_DIR" = "$TARGET_DIR" ]; then
  echo "ERROR: Extract upgrade archive to a different directory from the existing installation." >&2
  exit 1
fi
if [ ! -f "$TARGET_DIR/bot.py" ] || [ ! -f "$TARGET_DIR/guard.py" ] || [ ! -f "$TARGET_DIR/.env" ]; then
  echo "ERROR: Target must be an existing installation with bot.py, guard.py and .env" >&2
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo bash upgrade.sh $TARGET_DIR" >&2
  exit 1
fi
if [ ! -x "$TARGET_DIR/.venv/bin/python" ]; then
  echo "ERROR: Existing .venv Python missing. Recreate it before upgrading." >&2
  exit 1
fi
if ! systemctl cat "$SERVICE" >/dev/null 2>&1; then
  echo "ERROR: systemd service $SERVICE not found; manual deployment required." >&2
  exit 1
fi
# Run tests before touching the live installation.
cd "$SOURCE_DIR"
"$TARGET_DIR/.venv/bin/python" -m py_compile bot.py guard.py resusage.py
"$TARGET_DIR/.venv/bin/python" -m unittest discover -s tests -q
printf '\nTests passed. Stopping existing service...\n'
systemctl stop "$SERVICE"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="$TARGET_DIR/backups/upgrade-$STAMP"
mkdir -p "$BACKUP"
chmod 700 "$BACKUP"
for file in .env bot.py guard.py resusage.py README.fa.md UPGRADE.fa.md requirements.txt; do
  if [ -e "$TARGET_DIR/$file" ]; then cp -a "$TARGET_DIR/$file" "$BACKUP/"; fi
done
# Backup local SQLite after the service has stopped. Custom GUARD_DB paths
# outside data/ require a separate operator backup.
if [ -d "$TARGET_DIR/data" ]; then cp -a "$TARGET_DIR/data" "$BACKUP/data"; fi
owner="$(stat -c '%u:%g' "$TARGET_DIR/bot.py")"
for file in bot.py guard.py resusage.py README.fa.md UPGRADE.fa.md requirements.txt VERSION; do
  cp "$SOURCE_DIR/$file" "$TARGET_DIR/$file"
  chown "$owner" "$TARGET_DIR/$file"
done
mkdir -p "$TARGET_DIR/tests"
for test_file in "$SOURCE_DIR"/tests/*.py; do
  cp "$test_file" "$TARGET_DIR/tests/"
  chown "$owner" "$TARGET_DIR/tests/$(basename "$test_file")"
done
# There is no migration to run by hand; SQLite tables are updated on startup.
if ! systemctl restart "$SERVICE" || ! systemctl is-active --quiet "$SERVICE"; then
  echo "ERROR: Restart failed; rolling back code." >&2
  for file in bot.py guard.py resusage.py README.fa.md UPGRADE.fa.md requirements.txt; do
    if [ -f "$BACKUP/$file" ]; then cp -a "$BACKUP/$file" "$TARGET_DIR/$file"; fi
  done
  systemctl restart "$SERVICE" || true
  exit 1
fi
sleep 3
if ! systemctl is-active --quiet "$SERVICE"; then
  echo "ERROR: Service did not stay running; rolling back code." >&2
  for file in bot.py guard.py resusage.py README.fa.md UPGRADE.fa.md requirements.txt; do
    if [ -f "$BACKUP/$file" ]; then cp -a "$BACKUP/$file" "$TARGET_DIR/$file"; fi
  done
  systemctl restart "$SERVICE" || true
  exit 1
fi
printf '\nUpgrade complete. Backup: %s\n' "$BACKUP"
printf 'IMPORTANT: Set /mode dry, then repeat /interval N once to sync interval + window.\n'
printf 'Check /status, /user TEST_USER and /check before /mode live.\n'
systemctl --no-pager --full status "$SERVICE" | head -n 16 || true
