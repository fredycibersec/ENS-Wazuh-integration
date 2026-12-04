#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# ENS module software-changes — uninstaller. Usage: sudo bash uninstall.sh [--yes]
set -euo pipefail
WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
OSSEC_CONF="$WAZUH_DIR/etc/ossec.conf"
YES=false; [[ "${1:-}" == "--yes" ]] && YES=true
[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }

cp -p "$OSSEC_CONF" "$OSSEC_CONF.bak-ens-software-$(date +%Y%m%d%H%M%S)"
# remove the integration block between the markers
sed -i '/<!-- ENS module software-changes: BEGIN -->/,/<!-- ENS module software-changes: END -->/d' "$OSSEC_CONF"
rm -f "$WAZUH_DIR/etc/rules/ens_software_changes_rules.xml" \
      "$WAZUH_DIR/etc/decoders/ens_apt_history_decoders.xml" \
      "$WAZUH_DIR/integrations/custom-ens-software" \
      "$WAZUH_DIR/integrations/custom-ens-software.py" \
      "$WAZUH_DIR/integrations/ens_software_flush.py" \
      /etc/cron.d/ens-software-flush
echo "Removed rules, decoders, integration, flusher and cron."
echo "Kept (remove by hand if you want): $WAZUH_DIR/etc/ens_software.conf, the spool"
echo "  $WAZUH_DIR/logs/ens_software_spool.jsonl and the agent group 'ens-software'"
echo "  (unassign agents first: agent_groups -r -i <ID> -g ens-software)."

OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
grep -E "ERROR|CRITICAL" <<<"$OUT" && { echo "analysisd -t reports errors: check before restarting." >&2; exit 1; }
if $YES || { read -rp "Restart the Wazuh manager now? [y/N] " a; [[ "${a,,}" == "y" ]]; }; then
  "$WAZUH_DIR/bin/wazuh-control" restart >/dev/null && echo "Manager restarted."
else
  echo "Restart the manager to finish: $WAZUH_DIR/bin/wazuh-control restart"
fi
