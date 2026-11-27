#!/usr/bin/env bash
# PGIPGuard - management console for the PasarGuard IP Guard bot
# Template file: __APP_DIR__ is replaced with the real path at install time.
set -Eeuo pipefail

APP_DIR=__APP_DIR__
UNIT="pasarguard-ip-guard.service"
ENV_FILE="$APP_DIR/.env"
CLI_PATH="/usr/local/bin/PGIPGuard"
SUDOERS_FILE="/etc/sudoers.d/pgipguard-service"
SYSTEMCTL_PATH="/usr/bin/systemctl"
GITHUB_REPO="ReZNoCoder/PGIPGuard"
ARCHIVE_URL="https://github.com/$GITHUB_REPO/archive/refs"
RELEASE_REFS_URL="https://api.github.com/repos/$GITHUB_REPO/git/matching-refs/tags/v"
VERSION_PATTERN='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'

if [ "$EUID" -eq 0 ] && [ ! -f "$ENV_FILE" ]; then
  echo "Config file not found: $ENV_FILE" >&2
  echo "Install the bot first: sudo bash install.sh" >&2
  exit 1
fi

# ---------- helpers ----------
require_root() {
  [ "$EUID" -eq 0 ] && return 0
  echo "This option requires root. Open the console with sudo PGIPGuard." >&2
  return 1
}

control_service() {
  local action="$1"
  if [ "$EUID" -eq 0 ]; then
    "$SYSTEMCTL_PATH" "$action" "$UNIT"
  elif ! sudo -n -- "$SYSTEMCTL_PATH" "$action" "$UNIT"; then
    echo "Could not $action $UNIT. Check the error above and the configured Linux operator." >&2
    return 1
  fi
}

get_env() { sed -n "s|^$1=||p" "$ENV_FILE" 2>/dev/null | head -n 1 || true; }
set_env() {
  local k="$1" v="$2" esc
  esc=$(printf '%s' "$v" | sed -e 's/[\\&|]/\\&/g')
  if grep -q "^${k}=" "$ENV_FILE" 2>/dev/null; then
    printf 's|^%s=.*|%s=%s|\n' "$k" "$k" "$esc" | sed -i -f - "$ENV_FILE"
  else
    printf '%s=%s\n' "$k" "$v" >> "$ENV_FILE"
  fi
  chmod 600 "$ENV_FILE"
}

mask() {
  local s="$1" n
  n=${#s}
  if [ "$n" -le 8 ]; then printf '****'
  else printf '%s%s%s' "${s:0:4}" "$(printf '%*s' $((n - 8)) '' | tr ' ' '*')" "${s: -4}"
  fi
}

db_path() {
  local db
  db="$(get_env GUARD_DB)"
  [ -n "$db" ] || return 1
  case "$db" in /*) ;; *) db="$APP_DIR/$db";; esac
  [ -f "$db" ] || return 1
  printf '%s' "$db"
}

db_has_panel_override() {
  local db n
  db="$(db_path)" || return 1
  command -v sqlite3 >/dev/null 2>&1 || return 1
  n="$(sqlite3 "$db" "SELECT COUNT(*) FROM settings WHERE key IN ('panel_url','panel_api_key');" 2>/dev/null || echo 0)"
  [ "${n:-0}" -gt 0 ] 2>/dev/null
}

restart_bot() {
  control_service restart || return 0
  sleep 2
  if systemctl is-active --quiet "$UNIT"; then
    echo "OK: service restarted and active."
  else
    echo "Warning: service is not active. Recent logs:" >&2
    journalctl -u "$UNIT" -n 30 --no-pager | tail -n 15 >&2 || true
  fi
}

# ---------- actions ----------
do_status() {
  systemctl --no-pager status "$UNIT" || true
}

do_start() { control_service start || return 0; sleep 1; systemctl is-active --quiet "$UNIT" && echo "OK: started." || echo "Warning: failed to start; see: journalctl -u $UNIT -n 30"; }
do_stop()  { control_service stop || return 0; systemctl is-active --quiet "$UNIT" && echo "Warning: still active." || echo "OK: stopped."; }
do_restart(){ restart_bot; }
do_logs()  { journalctl -u "$UNIT" -n 80 --no-pager; }
do_logs_live(){ echo "(live log; press q to return)"; journalctl -u "$UNIT" -n 20 -f; }

show_config() {
  echo "================ Current configuration ================"
  echo "Install dir       : $APP_DIR"
  echo "Version           : $(cat "$APP_DIR/VERSION" 2>/dev/null || echo '?')"
  echo "Service status    : $(systemctl is-active "$UNIT" 2>/dev/null || echo '?') / start on boot: $(systemctl is-enabled "$UNIT" 2>/dev/null || echo '?')"
  echo "TELEGRAM_BOT_TOKEN: $(mask "$(get_env TELEGRAM_BOT_TOKEN)")"
  echo "TELEGRAM_ADMIN_IDS: $(get_env TELEGRAM_ADMIN_IDS)"
  echo "GUARD_DB          : $(get_env GUARD_DB)"
  echo "Panel config      : stored in the bot database with /setpanel (never set by installer or console)"
  if db_has_panel_override; then
    echo "                    current values: /setpanel is set (show them with /panel in Telegram)"
  else
    echo "                    current values: /panel in Telegram shows 'not set' until you send /setpanel"
  fi
  if [ -n "$(get_env PG_BASE_URL)" ] || [ -n "$(get_env PG_API_KEY)" ]; then
    echo "                    legacy PG_BASE_URL/PG_API_KEY still in .env: remove them and use /setpanel"
  fi
  echo "======================================================="
}

change_token() {
  local t
  read -r -s -p "New bot token (hidden input): " t; echo
  [ -n "$t" ] || { echo "Cancelled."; return; }
  if [[ ! "$t" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]]; then
    echo "Note: this does not look like a bot token (digits:KEY); saved anyway."
  fi
  set_env TELEGRAM_BOT_TOKEN "$t"
  echo "Saved; restarting the bot to apply..."
  restart_bot
}

change_admins() {
  local a
  read -r -p "Admin numeric Telegram IDs, comma separated (e.g. 111,222): " a
  a="$(echo "$a" | tr -d ' ')"
  if [[ ! "$a" =~ ^[0-9]+(,[0-9]+)*$ ]]; then
    echo "Invalid value; digits and commas only. Cancelled."
    return
  fi
  set_env TELEGRAM_ADMIN_IDS "$a"
  echo "Saved; restarting the bot to apply..."
  restart_bot
}

do_uninstall() {
  read -r -p "Stop and remove the service and the PGIPGuard command? [y/N] " ok
  [[ "${ok:-}" =~ ^[yY]$ ]] || { echo "Cancelled."; return; }
  systemctl disable --now "$UNIT" 2>/dev/null || true
  rm -f "/etc/systemd/system/$UNIT"
  systemctl daemon-reload
  rm -f "$CLI_PATH"
  rm -f -- "$SUDOERS_FILE"
  echo "OK: service and PGIPGuard command removed."
  read -r -p "Delete the install directory $APP_DIR as well? [y/N] " ok
  if [[ "${ok:-}" =~ ^[yY]$ ]]; then
    if [ -n "$APP_DIR" ] && [ "$APP_DIR" != "/" ] && [ -d "$APP_DIR" ]; then
      rm -rf "$APP_DIR"
      echo "OK: install directory deleted."
    else
      echo "Refused: invalid path, directory not deleted."
    fi
  fi
}

show_version() {
  echo "Installed version: $(cat "$APP_DIR/VERSION" 2>/dev/null || echo 'unknown')"
  echo "Install dir      : $APP_DIR"
  echo "bot.py modified  : $(stat -c %y "$APP_DIR/bot.py" 2>/dev/null | cut -d. -f1 || echo '?')"
}

installed_version() {
  local version
  if [ ! -r "$APP_DIR/VERSION" ]; then
    echo "Cannot read the installed version." >&2
    return 1
  fi
  version="$(<"$APP_DIR/VERSION")"
  if ! [[ "$version" =~ ^${VERSION_PATTERN}$ ]]; then
    echo "Installed VERSION is invalid." >&2
    return 1
  fi
  printf '%s\n' "$version"
}

github_download() {
  curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 120 --retry 2 "$@"
}

download_version() {
  local ref="$1" workdir="$2"
  if ! github_download "$ARCHIVE_URL/$ref.tar.gz" -o "$workdir/source.tar.gz"; then
    echo "Could not download the update. Check network access to GitHub." >&2
    return 1
  fi
  mkdir -- "$workdir/source" || return 1
  if ! tar -xzf "$workdir/source.tar.gz" --strip-components=1 --no-same-owner --no-same-permissions -C "$workdir/source"; then
    echo "Could not extract the update archive." >&2
    return 1
  fi
  if [ ! -f "$workdir/source/VERSION" ] || [ ! -f "$workdir/source/upgrade.sh" ]; then
    echo "The update archive does not contain VERSION or upgrade.sh." >&2
    return 1
  fi
}

do_update() (
  local installed available workdir answer
  installed="$(installed_version)" || exit 1
  workdir="$(mktemp -d /tmp/pgipguard-update.XXXXXXXX)" || exit 1
  trap 'rm -rf -- "$workdir"' EXIT
  echo "Checking $GITHUB_REPO (main) for updates..."
  download_version heads/main "$workdir" || exit 1
  available="$(<"$workdir/source/VERSION")"
  if ! [[ "$available" =~ ^${VERSION_PATTERN}$ ]]; then
    echo "GitHub VERSION is invalid." >&2
    exit 1
  fi
  if [ "$installed" = "$available" ]; then
    echo "Already up to date ($installed)."
    exit 0
  fi
  if [ "$(printf '%s\n' "$installed" "$available" | sort -V | sed -n '1p')" != "$installed" ]; then
    echo "Installed version $installed is newer than GitHub version $available. No downgrade performed."
    exit 0
  fi
  echo "Update available: $installed -> $available"
  echo "The update runs tests, takes a backup, and restarts the service."
  echo "Set /mode dry in Telegram before continuing."
  read -r -p "Install this update? [y/N] " answer </dev/tty || exit 0
  if ! [[ "$answer" =~ ^[yY]$ ]]; then
    echo "Update cancelled."
    exit 0
  fi
  bash "$workdir/source/upgrade.sh" "$APP_DIR" "$installed"
)

published_versions() {
  local response
  response="$(github_download -H 'Accept: application/vnd.github+json' "$RELEASE_REFS_URL")" || return 1
  "$APP_DIR/.venv/bin/python" -c '
import json
import re
import sys

try:
    refs = json.load(sys.stdin)
    if not isinstance(refs, list):
        raise ValueError
    names = [entry["ref"] for entry in refs]
    pattern = re.compile("refs/tags/v(" + sys.argv[1] + ")")
    versions = {match[1] for name in names if (match := pattern.fullmatch(name))}
except (KeyError, TypeError, ValueError):
    sys.exit("Invalid version list from GitHub.")
for version in sorted(versions, key=lambda value: tuple(map(int, value.split("."))), reverse=True):
    print(version)
' "$VERSION_PATTERN" <<< "$response"
}

do_switch_version() (
  local installed listing selected count index label choice answer workdir
  local -a versions
  installed="$(installed_version)" || exit 1
  echo "Checking $GITHUB_REPO for published versions..."
  if ! listing="$(published_versions)"; then
    echo "Could not load versions from GitHub. Check network access or try again later." >&2
    exit 1
  fi
  if [ -z "$listing" ]; then
    echo "No published versions found."
    exit 0
  fi
  mapfile -t versions <<< "$listing"
  count=${#versions[@]}
  printf '\nInstalled version: v%s\n\n' "$installed"
  for index in "${!versions[@]}"; do
    label=""
    if [ "$index" -eq 0 ]; then label=" (Latest release)"; fi
    if [ "${versions[index]}" = "$installed" ]; then label+=" (Installed)"; fi
    printf ' %d) v%s%s\n' "$((index + 1))" "${versions[index]}" "$label"
  done
  echo " 0) Back"
  read -r -p "Select a version: " choice </dev/tty || exit 0
  [ "$choice" != 0 ] || exit 0
  if ! [[ "$choice" =~ ^[1-9][0-9]*$ ]] || [ "${#choice}" -gt "${#count}" ] || (( choice > count )); then
    echo "Invalid version selection." >&2
    exit 1
  fi
  selected="${versions[choice - 1]}"
  if [ "$selected" = "$installed" ]; then
    echo "Version v$installed is already installed."
    exit 0
  fi
  printf 'Switch bot from v%s to v%s.\n' "$installed" "$selected"
  echo "Settings and data are kept. Tests and a backup run before the bot is restarted."
  echo "Set /mode dry in Telegram before continuing."
  read -r -p "Install v$selected? [y/N] " answer </dev/tty || exit 0
  if ! [[ "$answer" =~ ^[yY]$ ]]; then
    echo "Version switch cancelled."
    exit 0
  fi
  workdir="$(mktemp -d /tmp/pgipguard-switch.XXXXXXXX)" || exit 1
  trap 'rm -rf -- "$workdir"' EXIT
  download_version "tags/v$selected" "$workdir" || exit 1
  if [ "$(<"$workdir/source/VERSION")" != "$selected" ]; then
    echo "The archive VERSION does not match v$selected." >&2
    exit 1
  fi
  bash "$APP_DIR/upgrade.sh" "$APP_DIR" "$installed" "$workdir/source"
)

if [ "$#" -ne 0 ]; then
  if [ "$#" -eq 1 ]; then
    case "$1" in
      --update) require_root && do_update; exit;;
      --switch-version) require_root && do_switch_version; exit;;
    esac
  fi
  echo "Usage: PGIPGuard [--update | --switch-version]" >&2
  exit 1
fi

# ---------- menu ----------
while true; do
  echo
  echo "+==================================================+"
  echo "|       PGIPGuard - bot management console         |"
  echo "| Status: $(systemctl is-active "$UNIT" 2>/dev/null || echo '?')  |  Version: $(cat "$APP_DIR/VERSION" 2>/dev/null || echo '?')"
  echo "+==================================================+"
  echo "  1) Show service status"
  echo "  2) Start bot"
  echo "  3) Stop bot"
  echo "  4) Restart bot"
  echo "  5) Show last 80 log lines"
  echo "  6) Follow logs live (press q to quit)"
  echo "  7) Show current configuration"
  echo "  8) Change bot token"
  echo "  9) Change admin Telegram IDs"
  echo " 10) Show version"
  echo " 11) Uninstall completely"
  echo " 12) Update bot from GitHub (main)"
  echo " 13) Switch bot version (published tags)"
  echo "  0) Exit"
  echo "+==================================================+"
  echo "  Panel URL and API key are changed ONLY inside the bot: /setpanel https://panel.example.com pg_key_xxx"
  read -r -p "Choice: " choice </dev/tty || exit 0
  case "$choice" in
    1) do_status;;
    2) do_start;;
    3) do_stop;;
    4) do_restart;;
    5) do_logs;;
    6) do_logs_live;;
    7) if require_root; then show_config; fi;;
    8) if require_root; then change_token; fi;;
    9) if require_root; then change_admins; fi;;
    10) show_version;;
    11) if require_root; then do_uninstall; exit 0; fi;;
    12)
      if [ "$EUID" -eq 0 ]; then
        do_update || echo "Update failed. See the output above." >&2
      else
        sudo -- "$CLI_PATH" --update || echo "Update failed or could not obtain sudo access." >&2
      fi
      ;;
    13)
      if [ "$EUID" -eq 0 ]; then
        do_switch_version || echo "Version switch failed. See the output above." >&2
      else
        sudo -- "$CLI_PATH" --switch-version || echo "Version switch failed or could not obtain sudo access." >&2
      fi
      ;;
    0|q|Q) exit 0;;
    *) echo "Invalid choice."; sleep 1;;
  esac
done
