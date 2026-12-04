#!/usr/bin/env bash
#
# Repair File Ownership & Permissions -- installer
# Publisher: Shroti Host
#
# Installs the plugin onto a live cPanel & WHM server:
#   - copies the unprivileged, user-facing app under cPanel's 3rdparty
#     docroot (served by cpsrvd as the authenticated cPanel account)
#   - copies the root-only privileged repair worker to a location outside
#     any web docroot
#   - installs a narrowly scoped sudoers rule that lets an authenticated
#     account invoke *only* that worker, as root, non-interactively
#   - registers the app with cPanel's AppConfig system so it appears
#     under Files in the cPanel (Jupiter) interface
#
# Must be run as root on the target cPanel & WHM server:
#   bash installer.sh
#
# Safe to re-run: every step is idempotent.

set -euo pipefail

# ---------------------------------------------------------------------------
# Presentation
# ---------------------------------------------------------------------------

if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_DIM=$'\033[2m'
  C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_YELLOW=$'\033[33m'
  C_BLUE=$'\033[34m'; C_CYAN=$'\033[36m'
else
  C_RESET=''; C_BOLD=''; C_DIM=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''; C_CYAN=''
fi

step()    { printf '%s%s==>%s %s%s\n' "$C_BOLD" "$C_BLUE" "$C_RESET" "$C_BOLD" "$1$C_RESET"; }
ok()      { printf '  %s✔%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
warn()    { printf '  %s!%s %s\n' "$C_YELLOW" "$C_RESET" "$1"; }
fail()    { printf '  %s✘ %s%s\n' "$C_RED" "$1" "$C_RESET"; exit 1; }
info()    { printf '  %s%s%s\n' "$C_DIM" "$1" "$C_RESET"; }

banner() {
  printf '\n%s%s' "$C_BOLD" "$C_CYAN"
  cat <<'EOF'
  ____                    _         _____ _ _
 |  _ \ ___ _ __   __ _ (_)_ __   |  ___(_) | ___
 | |_) / _ \ '_ \ / _` || | '__|  | |_  | | |/ _ \
 |  _ <  __/ |_) | (_| || | |     |  _| | | |  __/
 |_| \_\___| .__/ \__,_||_|_|     |_|   |_|_|\___|
           |_|
 Ownership & Permissions Repair for cPanel
EOF
  printf '%s\n' "$C_RESET"
  printf '%sRepair File Ownership & Permissions%s\n' "$C_BOLD" "$C_RESET"
  printf 'by Shroti Host\n\n'
}

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
SRC_APP="$SCRIPT_DIR/src/app"
SRC_WORKER="$SCRIPT_DIR/src/worker/repair-worker.php"
SRC_CONF="$SCRIPT_DIR/src/conf/repairfileownership.conf"
SRC_SUDOERS="$SCRIPT_DIR/src/sudoers/repairfileownership.sudoers"

APP_NAME="repairfileownership"
APPCONFIG_DIR="/var/cpanel/apps"
APPCONFIG_FILE="$APPCONFIG_DIR/${APP_NAME}.conf"
DOCROOT_TARGET="/usr/local/cpanel/base/3rdparty/${APP_NAME}"
WORKER_DIR="/opt/repairfileownership/worker"
WORKER_TARGET="$WORKER_DIR/repair-worker.php"
SUDOERS_TARGET="/etc/sudoers.d/${APP_NAME}"
LOG_DIR="/var/log/repairfileownership"
REGISTER_BIN="/usr/local/cpanel/bin/register_appconfig"

# ---------------------------------------------------------------------------
# Steps
# ---------------------------------------------------------------------------

check_root() {
  step "Root check"
  if [[ "$(id -u)" -ne 0 ]]; then
    fail "This installer must be run as root (try: sudo bash installer.sh)"
  fi
  ok "Running as root"
}

detect_cpanel() {
  step "cPanel detection"
  if [[ ! -d /usr/local/cpanel ]]; then
    fail "cPanel & WHM was not found at /usr/local/cpanel. This plugin can only be installed on a cPanel & WHM server."
  fi
  if [[ ! -x /usr/local/cpanel/cpanel ]] && [[ ! -f /usr/local/cpanel/version ]]; then
    warn "cPanel was found but could not be fully verified; continuing anyway"
  fi
  local version="unknown"
  [[ -f /usr/local/cpanel/version ]] && version="$(cat /usr/local/cpanel/version)"
  ok "cPanel & WHM detected (version: ${version})"
}

detect_os() {
  step "OS detection"
  local pretty="unknown"
  if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    pretty="$(. /etc/os-release && echo "${PRETTY_NAME:-$NAME}")"
  fi
  ok "Detected OS: ${pretty}"

  case "$pretty" in
    *CloudLinux*|*AlmaLinux*|*"Rocky Linux"*|*CentOS*) ;;
    *) warn "This OS is not in the officially tested list, but installation will continue" ;;
  esac
}

detect_php() {
  step "Locating a PHP CLI binary for the repair worker"
  local candidates=(
    "/usr/local/cpanel/3rdparty/bin/php"
    "/usr/bin/php"
    "$(command -v php 2>/dev/null || true)"
  )
  PHP_BIN=""
  for candidate in "${candidates[@]}"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then
      PHP_BIN="$candidate"
      break
    fi
  done
  [[ -n "$PHP_BIN" ]] || fail "No PHP CLI binary was found. Install php-cli and re-run this installer."

  if ! grep -qix 'posix' <<<"$("$PHP_BIN" -m 2>/dev/null)"; then
    fail "The PHP binary at $PHP_BIN is missing the posix extension, which this plugin requires."
  fi

  ok "Using PHP CLI: $PHP_BIN"
}

check_kernel_protections() {
  step "Kernel link protections"
  # The repair worker refuses to run without this: it stops an account from
  # hard linking a system file into its home and having it handed over.
  if [[ "$(cat /proc/sys/fs/protected_hardlinks 2>/dev/null)" != "1" ]]; then
    fail "fs.protected_hardlinks is not 1. Enable it (sysctl -w fs.protected_hardlinks=1, and persist it in /etc/sysctl.d) and re-run."
  fi
  ok "fs.protected_hardlinks = 1"
}

detect_sudo() {
  step "Locating sudo"
  SUDO_BIN="$(command -v sudo || true)"
  [[ -n "$SUDO_BIN" && -x "$SUDO_BIN" ]] || fail "sudo was not found. It is required for the privilege-separated repair worker."
  ok "Using sudo: $SUDO_BIN"
}

install_files() {
  step "Install files"

  mkdir -p "$DOCROOT_TARGET"
  # Fresh copy each run so stale files from a previous version never linger.
  find "$DOCROOT_TARGET" -mindepth 1 -delete 2>/dev/null || true
  cp -R "$SRC_APP"/. "$DOCROOT_TARGET"/
  rm -f "$DOCROOT_TARGET/config/runtime.php.dist"
  ok "Application installed to $DOCROOT_TARGET"

  mkdir -p "$WORKER_DIR"
  install -m 0700 -o root -g root "$SRC_WORKER" "$WORKER_TARGET"
  ok "Repair worker installed to $WORKER_TARGET"

  mkdir -p "$LOG_DIR"
  chown root:root "$LOG_DIR"
  chmod 0700 "$LOG_DIR"
  ok "Audit log directory ready at $LOG_DIR"
}

generate_runtime_config() {
  step "Generating runtime configuration"

  local config_target="$DOCROOT_TARGET/config/runtime.php"
  mkdir -p "$DOCROOT_TARGET/config"

  sed \
    -e "s#__SUDO_BIN__#${SUDO_BIN}#g" \
    -e "s#__PHP_BIN__#${PHP_BIN}#g" \
    -e "s#__WORKER_PATH__#${WORKER_TARGET}#g" \
    "$SCRIPT_DIR/src/app/config/runtime.php.dist" > "$config_target"

  chown root:root "$config_target"
  chmod 0644 "$config_target"
  ok "Runtime configuration written to $config_target"
}

install_sudoers() {
  step "Installing sudoers policy"

  local tmp
  tmp="$(mktemp)"
  sed \
    -e "s#__PHP_BIN__#${PHP_BIN}#g" \
    -e "s#__WORKER_PATH__#${WORKER_TARGET}#g" \
    "$SRC_SUDOERS" > "$tmp"

  if command -v visudo >/dev/null 2>&1; then
    if ! visudo -c -f "$tmp" >/dev/null; then
      rm -f "$tmp"
      fail "Generated sudoers policy failed validation (visudo -c). Aborting before touching /etc/sudoers.d."
    fi
  else
    warn "visudo not found; skipping syntax validation"
  fi

  install -m 0440 -o root -g root "$tmp" "$SUDOERS_TARGET"
  rm -f "$tmp"
  ok "Sudoers policy installed to $SUDOERS_TARGET"
}

set_permissions() {
  step "Set permissions"

  chown -R root:root "$DOCROOT_TARGET"
  find "$DOCROOT_TARGET" -type d -exec chmod 0755 {} +
  find "$DOCROOT_TARGET" -type f -exec chmod 0644 {} +
  ok "Application files locked to root:root, 0755 dirs / 0644 files"

  # The worker's containing directories must stay *searchable* (execute
  # bit) by every account, even though nothing in them is readable or
  # writable by anyone but root: RepairClient (running as the
  # unprivileged cPanel account) needs to stat() the worker script itself
  # to verify its ownership/permissions before ever invoking sudo. stat()
  # only requires execute ("search") permission on each parent directory
  # -- it does not require any permission on the target file -- so 0711
  # (rwx for root, --x for everyone else) grants exactly that and nothing
  # more: no one but root can list or read the directory's contents.
  chown -R root:root "$(dirname "$WORKER_DIR")"
  chmod 0711 "$(dirname "$WORKER_DIR")"
  chmod 0711 "$WORKER_DIR"
  chmod 0700 "$WORKER_TARGET"
  ok "Worker directory locked to root:root 0711 (search-only), worker script 0700"
}

register_plugin() {
  step "Register plugin"

  mkdir -p "$APPCONFIG_DIR"
  cp "$SRC_CONF" "$APPCONFIG_FILE"
  chown root:root "$APPCONFIG_FILE"
  chmod 0644 "$APPCONFIG_FILE"

  if [[ -x "$REGISTER_BIN" ]]; then
    "$REGISTER_BIN" "$APPCONFIG_FILE" || fail "register_appconfig failed to register the plugin"
    ok "Registered with cPanel AppConfig ($REGISTER_BIN)"
  else
    warn "register_appconfig not found at $REGISTER_BIN; the .conf file was staged but not registered."
    warn "Register it manually once cPanel tooling is available:"
    warn "  $REGISTER_BIN $APPCONFIG_FILE"
  fi
}

verify_installation() {
  step "Verify installation"
  local problems=0

  if [[ -f "$DOCROOT_TARGET/index.php" ]]; then
    ok "index.php present"
  else
    warn "index.php missing"
    problems=$((problems+1))
  fi

  if [[ -f "$DOCROOT_TARGET/config/runtime.php" ]]; then
    ok "runtime.php generated"
  else
    warn "runtime.php missing"
    problems=$((problems+1))
  fi

  if [[ -f "$WORKER_TARGET" ]]; then
    local owner mode
    owner="$(stat -c '%U' "$WORKER_TARGET" 2>/dev/null || stat -f '%Su' "$WORKER_TARGET")"
    mode="$(stat -c '%a' "$WORKER_TARGET" 2>/dev/null || stat -f '%Lp' "$WORKER_TARGET")"
    if [[ "$owner" == "root" && "$mode" == "700" ]]; then
      ok "Repair worker ownership/permissions correct (root:root 0700)"
    else
      warn "Repair worker permissions look wrong (owner=$owner mode=$mode)"
      problems=$((problems+1))
    fi
  else
    warn "Repair worker missing"
    problems=$((problems+1))
  fi

  if [[ -f "$SUDOERS_TARGET" ]]; then
    ok "Sudoers policy present at $SUDOERS_TARGET"
  else
    warn "Sudoers policy missing"
    problems=$((problems+1))
  fi

  if [[ -f "$APPCONFIG_FILE" ]]; then
    ok "AppConfig registration file present at $APPCONFIG_FILE"
  else
    warn "AppConfig registration file missing"
    problems=$((problems+1))
  fi

  if [[ "$problems" -gt 0 ]]; then
    fail "Installation finished with $problems problem(s). Review the warnings above."
  fi
}

success_banner() {
  printf '\n%s%s' "$C_BOLD" "$C_GREEN"
  cat <<'EOF'
  ______  ______  ____________________
 / __/ / / / ___/ / ___/ __/ __/ __/ __/
 _\ \/ /_/ / /__  / __/ / _// _// _<_\ \
/___/\____/\___/  /___/_____/___/___/___/
EOF
  printf '%s\n' "$C_RESET"
  printf '%sRepair File Ownership & Permissions was installed successfully.%s\n' "$C_BOLD" "$C_RESET"
  printf 'It will appear in cPanel under %sFiles → Repair File Ownership & Permissions%s.\n' "$C_BOLD" "$C_RESET"
  printf '\nUseful paths:\n'
  printf '  App:        %s\n' "$DOCROOT_TARGET"
  printf '  Worker:     %s\n' "$WORKER_TARGET"
  printf '  Sudoers:    %s\n' "$SUDOERS_TARGET"
  printf '  AppConfig:  %s\n' "$APPCONFIG_FILE"
  printf '  Audit log:  %s/audit.log\n' "$LOG_DIR"
  printf '\nTo remove the plugin, run: bash uninstall.sh\n\n'
}

main() {
  banner
  check_root
  detect_cpanel
  detect_os
  detect_php
  check_kernel_protections
  detect_sudo
  install_files
  generate_runtime_config
  install_sudoers
  set_permissions
  register_plugin
  verify_installation
  success_banner
}

main "$@"
