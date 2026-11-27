#!/usr/bin/env bash
# Safely upgrade a previous PasarGuard IP Guard installation.
set -Eeuo pipefail
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET_DIR="${1:-/root/pasarguard-ip-guard}"
EXPECTED_VERSION="${2:-}"
# The installed upgrader can also deploy an extracted release from the version menu.
SWITCH_SOURCE="${3:-}"
if [ -n "$SWITCH_SOURCE" ]; then
  SOURCE_DIR="$(realpath -e -- "$SWITCH_SOURCE")"
fi
SERVICE="pasarguard-ip-guard"
CLI_PATH="/usr/local/bin/PGIPGuard"
TARGET_DIR="$(realpath -m -- "$TARGET_DIR")"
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
service_dir="$(systemctl show "$SERVICE" -p WorkingDirectory --value)"
if [ -n "$service_dir" ] && [ "$(realpath -m -- "$service_dir")" != "$TARGET_DIR" ]; then
  echo "ERROR: The service uses $service_dir, not $TARGET_DIR." >&2
  exit 1
fi
command -v flock >/dev/null 2>&1 || { echo "ERROR: flock is required for upgrades." >&2; exit 1; }
exec 9>/run/pgipguard-upgrade.lock
flock -n 9 || { echo "ERROR: An upgrade is already in progress." >&2; exit 1; }
if [ -n "$EXPECTED_VERSION" ] && { [ ! -r "$TARGET_DIR/VERSION" ] || [ "$(<"$TARGET_DIR/VERSION")" != "$EXPECTED_VERSION" ]; }; then
  echo "ERROR: The installed version changed while checking for updates. Check again." >&2
  exit 1
fi
cd "$SOURCE_DIR"
python_files=(bot.py guard.py resusage.py)
files=(bot.py guard.py resusage.py requirements.txt VERSION LICENSE
       README.md README.fa.md README.en.md CHANGELOG.fa.md UPGRADE.fa.md
       install-service.sh
       pasarguard-ip-guard.service.example .env.example tests/*.py)
removed_files=()
if [ -z "$SWITCH_SOURCE" ] || [ -f diagnostics.py ]; then
  python_files+=(diagnostics.py)
  files+=(diagnostics.py)
fi
if [ -n "$SWITCH_SOURCE" ]; then
  # Keep the installed management tools available even when selecting a legacy release.
  for file in diagnostics.py tests/test_bot.py tests/test_diagnostics.py; do
    if [ ! -f "$file" ]; then removed_files+=("$file"); fi
  done
else
  files+=(install.sh upgrade.sh pgipguard-cli.sh)
fi
for file in "${files[@]}"; do
  [ -f "$SOURCE_DIR/$file" ] || { echo "Missing upgrade file: $file" >&2; exit 1; }
done
"$TARGET_DIR/.venv/bin/python" -m py_compile "${python_files[@]}"
"$TARGET_DIR/.venv/bin/python" -m unittest discover -s tests -q
owner="$(stat -c '%u:%g' "$TARGET_DIR/bot.py")"
mkdir -p -- "$TARGET_DIR/backups"
BACKUP="$(mktemp -d "$TARGET_DIR/backups/upgrade-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")"
mkdir -- "$BACKUP/tests"

changed=0
rollback() {
  local status=$? file restore_failed=0
  trap - EXIT
  if [ "$changed" -eq 1 ]; then
    echo "Upgrade interrupted; restoring previous files from $BACKUP." >&2
    systemctl stop "$SERVICE" || restore_failed=1
    for file in "${files[@]}" "${removed_files[@]}"; do
      if [ -e "$BACKUP/$file" ] || [ -L "$BACKUP/$file" ]; then
        cp -a --remove-destination -- "$BACKUP/$file" "$TARGET_DIR/$file" || restore_failed=1
      else
        rm -f -- "$TARGET_DIR/$file" || restore_failed=1
      fi
    done
  fi
  if [ "$restore_failed" -eq 0 ]; then
    systemctl restart "$SERVICE" || restore_failed=1
  fi
  if [ "$restore_failed" -ne 0 ]; then
    echo "Recovery could not finish; inspect the service and backup at $BACKUP." >&2
  fi
  exit "$status"
}

printf '\nTests passed. Stopping existing service...\n'
systemctl stop "$SERVICE"
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for file in .env "${files[@]}" "${removed_files[@]}"; do
  if [ -e "$TARGET_DIR/$file" ] || [ -L "$TARGET_DIR/$file" ]; then
    cp -a -- "$TARGET_DIR/$file" "$BACKUP/$file"
  fi
done
# Copy the default SQLite data only while the service is stopped.
if [ -d "$TARGET_DIR/data" ]; then cp -a -- "$TARGET_DIR/data" "$BACKUP/data"; fi
mkdir -p -- "$TARGET_DIR/tests"
changed=1
for file in "${files[@]}"; do
  cp --remove-destination -- "$SOURCE_DIR/$file" "$TARGET_DIR/$file"
  chown -- "$owner" "$TARGET_DIR/$file"
done
for file in "${removed_files[@]}"; do
  rm -f -- "$TARGET_DIR/$file"
done
systemctl restart "$SERVICE"
sleep 3
systemctl is-active --quiet "$SERVICE"
if [ -z "$SWITCH_SOURCE" ] && [ -f "$CLI_PATH" ]; then
  # Refresh the global console without replacing its existing operator permissions.
  bash "$SOURCE_DIR/install.sh" --management-only --dir "$TARGET_DIR" --operator root
fi
trap - EXIT INT TERM
if [ -n "$SWITCH_SOURCE" ]; then
  printf '\nVersion switch complete. Backup: %s\n' "$BACKUP"
else
  printf '\nUpgrade complete. Backup: %s\n' "$BACKUP"
fi
printf 'Check /status, /user TEST_USER and /check before /mode live.\n'
systemctl --no-pager --full status "$SERVICE" | head -n 16 || true
