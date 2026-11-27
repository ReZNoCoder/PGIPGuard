#!/usr/bin/env bash
# PasarGuard IP Guard - automated installer for the Telegram bot (systemd + PGIPGuard CLI)
set -Eeuo pipefail

# Keep this release tag in sync with VERSION.
RELEASE_TAG="v3.11.0"
GITHUB_REPO="ReZNoCoder/PGIPGuard"
APP_DIR="/root/pasarguard-ip-guard"
UNIT_NAME="pasarguard-ip-guard.service"
UNIT_FILE="/etc/systemd/system/$UNIT_NAME"
CLI_PATH="/usr/local/bin/PGIPGuard"
SUDOERS_FILE="/etc/sudoers.d/pgipguard-service"
SYSTEMCTL_PATH="/usr/bin/systemctl"
OPERATOR="${SUDO_USER:-}"
TOKEN=""
ADMIN_IDS=""
ASSUME_YES=0
MANAGEMENT_ONLY=0

die() { echo "Error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

usage() {
  cat <<EOF
Usage: sudo bash install.sh [options]
       sudo bash -c "<downloaded install.sh content>" -- install [options]

  -d, --dir PATH       installation directory (default: $APP_DIR)
  -t, --token TOKEN    Telegram bot token from BotFather
  -a, --admins IDS     admin numeric Telegram IDs, comma separated (e.g. 111,222)
      --operator USER  Linux user allowed to control the bot (default: sudo caller)
      --management-only  update the console and operator access for an existing installation
      --repo OWNER/REPO  override the GitHub repository for online installation
  -y, --yes            fully automatic, no questions
  -h, --help           show this help

Panel URL and API key are NEVER asked here. After installation open a private
chat with the bot and send: /setpanel https://panel.example.com pg_key_xxx
The installer only writes TELEGRAM_BOT_TOKEN, TELEGRAM_ADMIN_IDS and GUARD_DB.

Full example:
  sudo bash install.sh -t 123:ABC -a 111,222
EOF
}

if [ "${1:-}" = install ]; then
  shift
fi
INSTALL_ARGS=("$@")
while [ $# -gt 0 ]; do
  case "$1" in
    -d|--dir)       [ $# -ge 2 ] || die "$1 requires a value"; APP_DIR="$2"; shift 2;;
    -t|--token)     [ $# -ge 2 ] || die "$1 requires a value"; TOKEN="$2"; shift 2;;
    -a|--admins)    [ $# -ge 2 ] || die "$1 requires a value"; ADMIN_IDS="$2"; shift 2;;
    --operator)     [ $# -ge 2 ] || die "$1 requires a value"; OPERATOR="$2"; shift 2;;
    --management-only) MANAGEMENT_ONLY=1; shift;;
    --repo)         [ $# -ge 2 ] || die "$1 requires a value"; GITHUB_REPO="$2"; shift 2;;
    -u|--panel-url|-k|--panel-key) die "$1 is not accepted: panel URL and API key are collected inside the bot with /setpanel";;
    -y|--yes)       ASSUME_YES=1; shift;;
    -h|--help)      usage; exit 0;;
    *) usage >&2; die "unknown option: $1";;
  esac
done

APP_DIR="${APP_DIR%/}"
[ -n "$APP_DIR" ] || die "install directory cannot be empty"
[ "$(id -u)" -eq 0 ] || die "run with sudo: sudo bash install.sh ..."
APP_DIR="$(realpath -m -- "$APP_DIR")"
if [ "$MANAGEMENT_ONLY" -eq 0 ]; then
  case "$APP_DIR" in
    /|*[[:space:][:cntrl:]]*|*%*|*\\*|*\"*|*\'*) die "invalid install directory for systemd";;
  esac
fi
[ -x "$SYSTEMCTL_PATH" ] && "$SYSTEMCTL_PATH" show-environment >/dev/null 2>&1 ||
  die "a running systemd system instance is required"

# When read by bash -c, this script has no adjacent project files.
if [ -z "${BASH_SOURCE[0]:-}" ]; then
  [[ "$GITHUB_REPO" =~ ^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$ ]] &&
    [[ "${GITHUB_REPO#*/}" != . && "${GITHUB_REPO#*/}" != .. ]] ||
    die "specify the GitHub repository with --repo OWNER/REPO"
  command -v curl >/dev/null 2>&1 || die "curl is required for online installation"
  command -v tar >/dev/null 2>&1 || die "tar is required for online installation"
  download_dir="$(mktemp -d /tmp/pgipguard-install.XXXXXXXX)"
  trap 'rm -rf -- "$download_dir"' EXIT
  mkdir "$download_dir/source"
  info "downloading $GITHUB_REPO at $RELEASE_TAG ..."
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 120 --retry 2 \
    "https://github.com/$GITHUB_REPO/archive/refs/tags/$RELEASE_TAG.tar.gz" \
    -o "$download_dir/project.tar.gz" || die "could not download the release archive"
  tar -xzf "$download_dir/project.tar.gz" --strip-components=1 \
    --no-same-owner --no-same-permissions -C "$download_dir/source" ||
    die "could not extract the release archive"
  for file in install.sh bot.py guard.py diagnostics.py resusage.py requirements.txt pgipguard-cli.sh VERSION; do
    [ -f "$download_dir/source/$file" ] || die "release archive is missing $file"
  done
  [ "v$(<"$download_dir/source/VERSION")" = "$RELEASE_TAG" ] ||
    die "release archive VERSION does not match $RELEASE_TAG"
  bash "$download_dir/source/install.sh" "${INSTALL_ARGS[@]}"
  exit
fi

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

if [ -n "$OPERATOR" ] && [ "$OPERATOR" != root ]; then
  [[ "$OPERATOR" =~ ^[a-z_][a-zA-Z0-9_.-]*$ ]] || die "invalid Linux operator username"
  id -u -- "$OPERATOR" >/dev/null 2>&1 || die "Linux user not found: $OPERATOR"
  command -v visudo >/dev/null 2>&1 || die "visudo is required to configure the operator"
  [ -d /etc/sudoers.d ] || die "sudoers include directory missing: /etc/sudoers.d"
fi

inter() { [ "$ASSUME_YES" -eq 0 ] && [ -t 0 ]; }

# ---------- .env helpers ----------
get_env() { sed -n "s|^$1=||p" "$ENV_FILE" 2>/dev/null | head -n 1 || true; }
set_env() {
  local k="$1" v="$2" esc
  esc=$(printf '%s' "$v" | sed -e 's/[\\&|]/\\&/g')
  if grep -q "^${k}=" "$ENV_FILE" 2>/dev/null; then
    printf 's|^%s=.*|%s=%s|\n' "$k" "$k" "$esc" | sed -i -f - "$ENV_FILE"
  else
    printf '%s=%s\n' "$k" "$v" >> "$ENV_FILE"
  fi
}

install_management() {
  local cli_src app_esc cli_tmp
  if [ -f "$SRC_DIR/pgipguard-cli.sh" ]; then
    cli_src="$SRC_DIR/pgipguard-cli.sh"
  elif [ -f "$APP_DIR/pgipguard-cli.sh" ]; then
    cli_src="$APP_DIR/pgipguard-cli.sh"
  else
    die "pgipguard-cli.sh not found"
  fi
  printf -v app_esc '%q' "$APP_DIR"
  app_esc="${app_esc//\\/\\\\}"
  app_esc="${app_esc//&/\\&}"
  app_esc="${app_esc//|/\\|}"
  cli_tmp="$(mktemp "$CLI_PATH.XXXXXXXX")"
  if ! sed "s|^APP_DIR=__APP_DIR__\$|APP_DIR=$app_esc|" "$cli_src" > "$cli_tmp" ||
     ! chmod 755 "$cli_tmp" || ! mv -fT -- "$cli_tmp" "$CLI_PATH"; then
    rm -f -- "$cli_tmp"
    die "could not install $CLI_PATH"
  fi
  info "installed the PGIPGuard command at $CLI_PATH"

  if [ -n "$OPERATOR" ] && [ "$OPERATOR" != root ]; then
    sudoers_tmp="$(mktemp /etc/sudoers.d/.pgipguard-service.XXXXXX)"
    trap 'rm -f -- "$sudoers_tmp"' EXIT
    printf '%s ALL=(root) NOPASSWD: %s start %s, %s stop %s, %s restart %s\n' \
      "$OPERATOR" "$SYSTEMCTL_PATH" "$UNIT_NAME" "$SYSTEMCTL_PATH" "$UNIT_NAME" \
      "$SYSTEMCTL_PATH" "$UNIT_NAME" > "$sudoers_tmp"
    chmod 0440 "$sudoers_tmp"
    visudo -cf "$sudoers_tmp" >/dev/null
    mv -fT -- "$sudoers_tmp" "$SUDOERS_FILE"
    trap - EXIT
    info "$OPERATOR can start, stop and restart the bot with PGIPGuard without a password"
  fi
}

if [ "$MANAGEMENT_ONLY" -eq 1 ]; then
  [ -z "$TOKEN$ADMIN_IDS" ] || die "--management-only does not accept token or admin settings"
  APP_DIR="$(realpath -e -- "$APP_DIR")"
  [ -f "$APP_DIR/bot.py" ] && [ -f "$APP_DIR/.env" ] || die "existing installation not found in $APP_DIR"
  "$SYSTEMCTL_PATH" cat "$UNIT_NAME" >/dev/null || die "existing service not found: $UNIT_NAME"
  install_management
  exit 0
fi

owner_source="$SRC_DIR/bot.py"
if [ -f "$APP_DIR/bot.py" ]; then
  owner_source="$APP_DIR/bot.py"
fi
app_owner="$(stat -c %u:%g -- "$owner_source")"

# ---------- 1) system prerequisites ----------
if ! command -v python3 >/dev/null 2>&1; then
  command -v apt-get >/dev/null 2>&1 || die "python3 is missing and apt-get was not found; install it manually"
  info "installing python3 ..."
  apt-get update -y
  apt-get install -y python3 ca-certificates
fi
info "creating install directory: $APP_DIR"
if [ ! -d "$APP_DIR" ]; then
  mkdir -p -- "$APP_DIR"
  chown -- "$app_owner" "$APP_DIR"
fi

# ---------- 2) copy bot files (when run from another directory) ----------
if [ "$SRC_DIR" != "$APP_DIR" ]; then
  info "copying bot files to $APP_DIR"
  for f in bot.py guard.py diagnostics.py resusage.py requirements.txt VERSION LICENSE README.md README.fa.md README.en.md CHANGELOG.fa.md \
           UPGRADE.fa.md .env.example install.sh install-service.sh upgrade.sh \
           pgipguard-cli.sh pasarguard-ip-guard.service.example; do
    [ -f "$SRC_DIR/$f" ] || continue
    cp --remove-destination -- "$SRC_DIR/$f" "$APP_DIR/$f"
    chown -- "$app_owner" "$APP_DIR/$f"
  done
  mkdir -p "$APP_DIR/tests"
  for test_file in "$SRC_DIR"/tests/*.py; do
    [ -f "$test_file" ] || continue
    target="$APP_DIR/tests/$(basename "$test_file")"
    cp --remove-destination -- "$test_file" "$target"
    chown -- "$app_owner" "$target"
  done
fi

# ---------- 3) virtualenv and dependencies ----------
if [ ! -x "$APP_DIR/.venv/bin/python" ]; then
  python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
    die "Python 3.10 or newer is required"
  info "creating virtualenv ..."
  if ! python3 -m venv "$APP_DIR/.venv"; then
    info "installing python3-venv ..."
    apt-get update -y
    apt-get install -y python3-venv
    python3 -m venv "$APP_DIR/.venv"
  fi
fi
"$APP_DIR/.venv/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
  die "the virtual environment must use Python 3.10 or newer"
info "installing dependencies (requirements.txt) ..."
"$APP_DIR/.venv/bin/pip" install -q -r "$APP_DIR/requirements.txt"

# ---------- 4) .env file ----------
ENV_FILE="$APP_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
  if [ -f "$APP_DIR/.env.example" ]; then cp "$APP_DIR/.env.example" "$ENV_FILE"
  elif [ -f "$SRC_DIR/.env.example" ]; then cp "$SRC_DIR/.env.example" "$ENV_FILE"
  else
    cat > "$ENV_FILE" <<'EOF'
TELEGRAM_BOT_TOKEN=
TELEGRAM_ADMIN_IDS=
GUARD_DB=./data/guard.sqlite3
EOF
  fi
  chmod 600 "$ENV_FILE"
  chown -- "$app_owner" "$ENV_FILE"
  info "created $ENV_FILE"
fi

if [ ! -f "$APP_DIR/.env.example" ] && [ -f "$SRC_DIR/.env.example" ]; then
  cp -f "$SRC_DIR/.env.example" "$APP_DIR/.env.example"
fi

# apply values passed via flags (empty flags keep existing .env values)
[ -n "$TOKEN" ] && set_env TELEGRAM_BOT_TOKEN "$TOKEN"
[ -n "$ADMIN_IDS" ] && set_env TELEGRAM_ADMIN_IDS "$ADMIN_IDS"
chmod 600 "$ENV_FILE"

# interactive questions only for empty/placeholder values
if inter; then
  cur="$(get_env TELEGRAM_BOT_TOKEN)"
  if [ -z "$cur" ] || [[ "$cur" == *REPLACE* ]]; then
    read -rs -p "Telegram bot token (from BotFather): " TOKEN
    echo
    [ -n "$TOKEN" ] && set_env TELEGRAM_BOT_TOKEN "$TOKEN"
  fi
  cur="$(get_env TELEGRAM_ADMIN_IDS)"
  if [ -z "$cur" ] || [ "$cur" = "123456789" ]; then
    read -r -p "Admin numeric Telegram IDs, comma separated (e.g. 111,222): " ADMIN_IDS
    [ -n "$ADMIN_IDS" ] && set_env TELEGRAM_ADMIN_IDS "$ADMIN_IDS"
  fi
fi

echo
echo "==> Panel URL and API key are not collected during installation."
echo "==> After the bot is running, send this in a private chat with the bot:"
echo "      /setpanel https://panel.example.com pg_key_xxx"
if [ -n "$(get_env PG_BASE_URL)" ] || [ -n "$(get_env PG_API_KEY)" ]; then
  echo "==> Note: this .env has legacy PG_BASE_URL/PG_API_KEY values from an older version."
  echo "==> The installer never changes them; the bot prefers /setpanel values from its database."
fi

# minimal validation
TOKEN_NOW="$(get_env TELEGRAM_BOT_TOKEN)"
ADMINS_NOW="$(get_env TELEGRAM_ADMIN_IDS)"
[[ "$TOKEN_NOW" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ && "$TOKEN_NOW" != *REPLACE* ]] \
  || die "invalid bot token (expected digits:KEY). Pass it with -t or fix $ENV_FILE manually."
[[ "$ADMINS_NOW" =~ ^[0-9]+(,[0-9]+)*$ ]] \
  || die "admin IDs must be numeric and comma separated (e.g. 111,222)."

# ---------- 5) systemd service ----------
APP_USER="$(stat -c %U "$APP_DIR/bot.py")"
[ "$APP_USER" != UNKNOWN ] || die "cannot resolve the service account for $APP_DIR/bot.py"
info "writing systemd unit: $UNIT_NAME"
cat > "$UNIT_FILE" <<EOF
[Unit]
Description=PasarGuard IP Guard Telegram Bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/.venv/bin/python $APP_DIR/bot.py
Restart=on-failure
RestartSec=10
UMask=0077
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

# ---------- 6) install PGIPGuard management command ----------
install_management

# ---------- 7) enable and start ----------
"$SYSTEMCTL_PATH" daemon-reload
"$SYSTEMCTL_PATH" enable "$UNIT_NAME" >/dev/null || die "could not enable $UNIT_NAME"
info "starting the service ..."
service_error="service is not running. Check logs: journalctl -u $UNIT_NAME -n 50 --no-pager"
"$SYSTEMCTL_PATH" restart "$UNIT_NAME" || die "$service_error"
sleep 2
"$SYSTEMCTL_PATH" is-active --quiet "$UNIT_NAME" || die "$service_error"
echo "Bot installed and running."

echo
echo "============ Install summary ============"
echo "Install dir    : $APP_DIR"
echo "Service        : $UNIT_NAME"
echo "Manage with    : PGIPGuard"
echo "Config file    : $ENV_FILE"
echo "Panel config   : set inside the bot with /setpanel (never collected by the installer)"
echo "Version        : $(cat "$APP_DIR/VERSION" 2>/dev/null || echo '?')"
echo "========================================="
echo "Send /start to the bot in Telegram. Status: systemctl status $UNIT_NAME --no-pager"
