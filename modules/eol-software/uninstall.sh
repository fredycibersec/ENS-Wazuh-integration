#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# ENS module eol-software — uninstaller. Usage: sudo bash uninstall.sh [--yes] [--purge]
#   --purge  also delete ens_eol.conf (credentials) and logs/ens_eol (state, findings)
# The read-only API user is NOT deleted (Wazuh API > Security > Users).
set -euo pipefail
WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
YES=false; PURGE=false
for a in "$@"; do case "$a" in --yes) YES=true ;; --purge) PURGE=true ;; *) echo "Unknown option: $a" >&2; exit 2 ;; esac; done
info() { echo -e "\033[0;32m[INFO]\033[0m  $*"; }
warn() { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }

rm -f "$WAZUH_DIR/etc/rules/ens_eol_rules.xml" "$WAZUH_DIR/integrations/ens_eol_detector.py" \
      "$WAZUH_DIR/integrations/ens_eol_create_api_user.sh" "$WAZUH_DIR/etc/ens_eol_mappings.json" \
      /etc/cron.d/ens-eol-detector
info "Rules, detector, mappings and cron removed"
if $PURGE; then
  rm -rf "$WAZUH_DIR/etc/ens_eol.conf" "$WAZUH_DIR/logs/ens_eol"
  info "Config and state removed"
else
  info "Kept $WAZUH_DIR/etc/ens_eol.conf and $WAZUH_DIR/logs/ens_eol (use --purge to delete)"
fi
OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
grep -E "ERROR|CRITICAL" <<<"$OUT" && { warn "analysisd -t reports problems: not restarting"; exit 1; }
if ! $YES; then read -rp "Restart the Wazuh manager now? [y/N] " ans; [[ "${ans,,}" == "y" ]] || { warn "Restart later: $WAZUH_DIR/bin/wazuh-control restart"; exit 0; }; fi
"$WAZUH_DIR/bin/wazuh-control" restart >/dev/null 2>&1 && info "Manager restarted."
warn "The read-only API user was not deleted (remove it from the Wazuh API if no longer needed)."
