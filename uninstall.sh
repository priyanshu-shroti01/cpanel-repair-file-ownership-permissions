#!/usr/bin/env bash
#
# Repair File Ownership & Permissions -- uninstaller
# Publisher: Shroti Host
#
# Removes everything installer.sh created: the AppConfig registration,
# the application docroot, the privileged worker, and the sudoers policy.
# Per-account scan/history data under each user's own
# ~/.repairfileownership/ directory is left untouched -- it belongs to the
# account, not to this installation, and is harmless if left in place.
#
# Must be run as root: bash uninstall.sh

set -euo pipefail

if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'; C_BOLD=$'\033[1m'; C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_BLUE=$'\033[34m'
else
  C_RESET=''; C_BOLD=''; C_RED=''; C_GREEN=''; C_BLUE=''
fi

step() { printf '%s%s==>%s %s%s\n' "$C_BOLD" "$C_BLUE" "$C_RESET" "$C_BOLD" "$1$C_RESET"; }
ok()   { printf '  %s✔%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
fail() { printf '  %s✘ %s%s\n' "$C_RED" "$1" "$C_RESET"; exit 1; }

APP_NAME="repairfileownership"
APPCONFIG_FILE="/var/cpanel/apps/${APP_NAME}.conf"
DOCROOT_TARGET="/usr/local/cpanel/base/3rdparty/${APP_NAME}"
WORKER_DIR="/opt/repairfileownership"
SUDOERS_TARGET="/etc/sudoers.d/${APP_NAME}"
UNREGISTER_BIN="/usr/local/cpanel/bin/unregister_appconfig"

printf '\n%sRepair File Ownership & Permissions -- Uninstaller%s\n' "$C_BOLD" "$C_RESET"
printf 'by Shroti Host\n\n'

if [[ "$(id -u)" -ne 0 ]]; then
  fail "This uninstaller must be run as root (try: sudo bash uninstall.sh)"
fi

step "Unregistering plugin from cPanel AppConfig"
if [[ -x "$UNREGISTER_BIN" && -f "$APPCONFIG_FILE" ]]; then
  "$UNREGISTER_BIN" "$APPCONFIG_FILE" || true
  ok "Unregistered via $UNREGISTER_BIN"
else
  ok "Nothing to unregister"
fi
rm -f "$APPCONFIG_FILE"

step "Removing sudoers policy"
rm -f "$SUDOERS_TARGET"
ok "Removed $SUDOERS_TARGET"

step "Removing application files"
rm -rf "$DOCROOT_TARGET"
ok "Removed $DOCROOT_TARGET"

step "Removing privileged repair worker"
rm -rf "$WORKER_DIR"
ok "Removed $WORKER_DIR"

step "Audit log"
printf '  Left in place at /var/log/repairfileownership for your records.\n'
printf '  Remove it manually with: rm -rf /var/log/repairfileownership\n'

printf '\n%sUninstall complete.%s Per-account scan history under each user'"'"'s own\n' "$C_BOLD" "$C_RESET"
# shellcheck disable=SC2088 # literal "~/..." for display purposes, not meant to expand
printf '~/.repairfileownership/ directory was left in place and can be removed by\n'
printf 'each account owner if desired.\n\n'
