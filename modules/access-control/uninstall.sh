#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# ENS module access-control — uninstaller. Usage: sudo bash uninstall.sh [--yes]
# Read-only users created with create_readonly_user.sh are NOT removed.
set -euo pipefail
WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"; YES=false
[[ "${1:-}" == "--yes" ]] && YES=true
info() { echo -e "\033[0;32m[INFO]\033[0m  $*"; }
warn() { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
rm -f "$WAZUH_DIR/etc/rules/ens_access_control_rules.xml" "$WAZUH_DIR/integrations/ens_credentials_audit.py" \
      "$WAZUH_DIR/integrations/ens_create_readonly_user.sh" "$WAZUH_DIR/etc/ens_access.conf" /etc/cron.d/ens-credentials-audit
info "Rules, audit script, helper, config and cron removed"
OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
grep -E "ERROR|CRITICAL" <<<"$OUT" && { warn "analysisd -t reports problems: not restarting"; exit 1; }
if ! $YES; then read -rp "Restart the Wazuh manager now? [y/N] " ans; [[ "${ans,,}" == "y" ]] || { warn "Restart later: $WAZUH_DIR/bin/wazuh-control restart"; exit 0; }; fi
"$WAZUH_DIR/bin/wazuh-control" restart >/dev/null 2>&1 && info "Manager restarted."
warn "Read-only users (indexer internal users + Wazuh security rules ens_readonly_*) were kept."
