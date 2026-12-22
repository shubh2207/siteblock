#!/usr/bin/env bash
# siteblock-timed-upgrade.sh
# Upgrades an existing "siteblock" install with any-site timed blocking and the latest CLI.
# Permanent blocks can never be timed or unlocked.
#
# Usage: sudo ./siteblock-timed-upgrade.sh
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
INSTALLER="$SCRIPT_DIR/siteblock-install.sh"
INSTALL_URL="https://raw.githubusercontent.com/shubh2207/siteblock/main/siteblock-install.sh"

if [[ -f $INSTALLER ]]; then
  exec bash "$INSTALLER" --upgrade "$@"
fi

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL "$INSTALL_URL" -o "$tmp"
bash "$tmp" --upgrade "$@"
