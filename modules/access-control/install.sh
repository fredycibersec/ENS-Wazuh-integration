#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module access-control — installer (Wazuh manager 4.x).
#   - Weekly audit of default passwords on the indexer and the Wazuh API
#     (ENS op.acc.5 / op.acc.6), rules 100240-100243.
#   - Helper to create read-only dashboard users (op.acc.3 / op.acc.4):
#     tools/create_readonly_user.sh (run it yourself; it is not automatic).
#
# Usage: sudo bash install.sh [--yes] [--no-restart] [--dry-run]
# Nothing is added to ossec.conf. A restart is only needed to load the rules.
#
# https://github.com/fredycibersec/ENS-Wazuh-integration
set -euo pipefail

WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_FILE="ens_access_control_rules.xml"
CRON_FILE="/etc/cron.d/ens-credentials-audit"
PY="$WAZUH_DIR/framework/python/bin/python3"
AUDIT="$WAZUH_DIR/integrations/ens_credentials_audit.py"

YES=false; RESTART=true; DRY=false
for a in "$@"; do
  case "$a" in
    --yes) YES=true ;; --no-restart) RESTART=false ;; --dry-run) DRY=true ;;
    *) echo "Unknown option: $a" >&2; exit 2 ;;
  esac
done
info() { echo -e "\033[0;32m[INFO]\033[0m  $*"; }
warn() { echo -e "\033[1;33m[WARN]\033[0m  $*"; }
die()  { echo -e "\033[0;31m[ERROR]\033[0m $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root."
[[ -x "$WAZUH_DIR/bin/wazuh-control" ]] || die "No Wazuh at $WAZUH_DIR (set WAZUH_DIR)."
"$WAZUH_DIR/bin/wazuh-control" info 2>/dev/null | grep -q 'WAZUH_TYPE="server"' \
  || die "This is not a Wazuh manager (WAZUH_TYPE must be server)."
VERSION=$("$WAZUH_DIR/bin/wazuh-control" info 2>/dev/null | sed -n 's/^WAZUH_VERSION="\(.*\)"/\1/p')
[[ "$VERSION" =~ ^v4\. ]] || die "Wazuh 4.x required (found ${VERSION:-unknown})."
[[ -x "$PY" ]] && "$PY" -c 'import requests' 2>/dev/null || die "Wazuh embedded Python with 'requests' not found."
info "Wazuh manager $VERSION"

OUR_IDS=$(grep -oP 'rule id="\K\d+' "$HERE/rules/$RULES_FILE" | sort -u)
CLASH=""
for f in "$WAZUH_DIR"/etc/rules/*.xml; do
  [[ "$(basename "$f")" == "$RULES_FILE" ]] && continue
  for id in $(grep -oP '<rule\s+id="\K\d+' "$f" 2>/dev/null || true); do
    grep -qx "$id" <<<"$OUR_IDS" && CLASH+=" $id($(basename "$f"))"
  done
done
[[ -z "$CLASH" ]] || die "Rule IDs already in use:$CLASH. Renumber rules/$RULES_FILE before installing."
info "Pre-flight OK: rule IDs $(head -1 <<<"$OUR_IDS")-$(tail -1 <<<"$OUR_IDS") are free."
$DRY && { info "Dry run: nothing changed."; exit 0; }

rollback() { warn "Rolling back..."; rm -f "$WAZUH_DIR/etc/rules/$RULES_FILE" "$CRON_FILE"; die "$1"; }

install -o root -g wazuh -m 640 "$HERE/rules/$RULES_FILE" "$WAZUH_DIR/etc/rules/$RULES_FILE"
install -o root -g wazuh -m 750 "$HERE/tools/ens_credentials_audit.py" "$AUDIT"
install -o root -g wazuh -m 750 "$HERE/tools/create_readonly_user.sh" "$WAZUH_DIR/integrations/ens_create_readonly_user.sh"
if [[ -f "$WAZUH_DIR/etc/ens_access.conf" ]]; then
  info "Keeping existing $WAZUH_DIR/etc/ens_access.conf"
else
  install -o root -g wazuh -m 640 "$HERE/etc/ens_access.conf" "$WAZUH_DIR/etc/ens_access.conf"
fi

RUN_CMD="$PY $AUDIT"
if [[ -d /etc/cron.d ]] && { command -v cron || command -v crond; } >/dev/null 2>&1; then
  cat > "$CRON_FILE" <<CRON
# ENS module access-control (https://github.com/fredycibersec/ENS-Wazuh-integration)
15 7 * * 1 root $RUN_CMD >/dev/null 2>&1
CRON
  chmod 644 "$CRON_FILE"
  info "Cron $CRON_FILE installed (Mondays 07:15)"
else
  warn "No cron daemon here (e.g. Wazuh in Docker). Run once a week from the host or a"
  warn "systemd timer:  $RUN_CMD   (docker: docker exec <manager> $RUN_CMD)"
fi

OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
if grep -E "ERROR|CRITICAL" <<<"$OUT" >/dev/null || grep -E "WARNING.*($RULES_FILE|10024[0-9])" <<<"$OUT" >/dev/null; then
  echo "$OUT" | grep -E "WARNING|ERROR|CRITICAL" >&2
  rollback "wazuh-analysisd -t reported problems with the new configuration."
fi
info "wazuh-analysisd -t: configuration OK"

if $RESTART && ! $YES; then
  read -rp "Restart the Wazuh manager now to load the rules (stops event processing for a few seconds)? [y/N] " ans
  [[ "${ans,,}" == "y" ]] || RESTART=false
fi
if $RESTART; then
  "$WAZUH_DIR/bin/wazuh-control" restart >/dev/null 2>&1 || die "Restart failed: check $WAZUH_DIR/logs/ossec.log"
  info "Manager restarted."
else
  warn "Restart the manager to load the rules: $WAZUH_DIR/bin/wazuh-control restart"
fi

echo; info "Checking default passwords now (read-only, nothing is changed):"
"$PY" "$AUDIT" --dry-run || true
cat <<EOT

Installed. Next steps:
  1. Any "DEFAULT PASSWORD" above: change it now (Wazuh docs: "Password management",
     wazuh-passwords-tool.sh). The weekly audit raises rule 100241 (level 12) while it lasts.
  2. Read-only dashboard user for auditors/management (no 'admin' for them):
       bash $WAZUH_DIR/integrations/ens_create_readonly_user.sh <user>
     (run it where the indexer admin certificate is, or set INDEXER_ADMIN_USER/PASS)
EOT
