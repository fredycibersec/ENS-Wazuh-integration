#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module eol-software — installer (Wazuh manager 4.x).
# Daily detection of end-of-life operating systems and software. ENS op.exp.4.
#
# Usage: sudo bash install.sh [--yes] [--no-restart] [--dry-run]
#   --yes         do not ask before restarting the manager
#   --no-restart  install everything but do not restart (do it yourself later)
#   --dry-run     only run the pre-flight checks
#
# Nothing is added to ossec.conf: the detector sends its events straight to
# analysisd. A restart is only needed to load the rules.
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

set -euo pipefail

WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RULES_FILE="ens_eol_rules.xml"
CRON_FILE="/etc/cron.d/ens-eol-detector"
PY="$WAZUH_DIR/framework/python/bin/python3"
DETECTOR="$WAZUH_DIR/integrations/ens_eol_detector.py"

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

# ---------------------------------------------------------------- pre-flight
[[ $EUID -eq 0 ]] || die "Run as root."
[[ -x "$WAZUH_DIR/bin/wazuh-control" ]] || die "No Wazuh at $WAZUH_DIR (set WAZUH_DIR)."
"$WAZUH_DIR/bin/wazuh-control" info 2>/dev/null | grep -q 'WAZUH_TYPE="server"' \
  || die "This is not a Wazuh manager (WAZUH_TYPE must be server)."
VERSION=$("$WAZUH_DIR/bin/wazuh-control" info 2>/dev/null | sed -n 's/^WAZUH_VERSION="\(.*\)"/\1/p')
[[ "$VERSION" =~ ^v4\. ]] || die "Wazuh 4.x required (found ${VERSION:-unknown})."
[[ -x "$PY" ]] || die "Wazuh embedded Python not found."
"$PY" -c 'import requests' 2>/dev/null || die "The embedded Python has no 'requests' module."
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
if curl -s -o /dev/null -m 10 https://endoflife.date/api/debian.json; then
  info "endoflife.date reachable"
else
  warn "endoflife.date NOT reachable from this host: the detector needs HTTPS to it (proxy? firewall?)."
fi
$DRY && { info "Dry run: nothing changed."; exit 0; }

# ---------------------------------------------------------------- install
rollback() {
  warn "Rolling back..."
  rm -f "$WAZUH_DIR/etc/rules/$RULES_FILE" "$CRON_FILE"
  die "$1"
}

install -o root -g wazuh -m 640 "$HERE/rules/$RULES_FILE" "$WAZUH_DIR/etc/rules/$RULES_FILE"
install -o root -g wazuh -m 750 "$HERE/tools/ens_eol_detector.py" "$DETECTOR"
install -o root -g wazuh -m 750 "$HERE/tools/create_api_user.sh" "$WAZUH_DIR/integrations/ens_eol_create_api_user.sh"
install -o root -g wazuh -m 640 "$HERE/etc/ens_eol_mappings.json" "$WAZUH_DIR/etc/ens_eol_mappings.json"
if [[ -f "$WAZUH_DIR/etc/ens_eol.conf" ]]; then
  info "Keeping existing $WAZUH_DIR/etc/ens_eol.conf"
else
  install -o root -g wazuh -m 640 "$HERE/etc/ens_eol.conf" "$WAZUH_DIR/etc/ens_eol.conf"
fi
install -d -o wazuh -g wazuh -m 750 "$WAZUH_DIR/logs/ens_eol"

RUN_CMD="$PY $DETECTOR"
if [[ -d /etc/cron.d ]] && { command -v cron || command -v crond; } >/dev/null 2>&1; then
  cat > "$CRON_FILE" <<CRON
# ENS module eol-software (https://github.com/fredycibersec/ENS-Wazuh-integration)
30 1 * * * root $RUN_CMD >/dev/null 2>>$WAZUH_DIR/logs/ens_eol/detector.log
CRON
  chmod 644 "$CRON_FILE"
  info "Cron $CRON_FILE installed (daily 01:30)"
else
  warn "No cron daemon here (e.g. Wazuh in Docker). Run once a day from the host or a"
  warn "systemd timer:  $RUN_CMD   (docker: docker exec <manager> $RUN_CMD)"
fi

# ---------------------------------------------------------------- validate
# wazuh-analysisd -t exits 0 even when it cannot read a rules file: read the output.
OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
if grep -E "ERROR|CRITICAL" <<<"$OUT" >/dev/null || grep -E "WARNING.*($RULES_FILE|1003[7][0-9])" <<<"$OUT" >/dev/null; then
  echo "$OUT" | grep -E "WARNING|ERROR|CRITICAL" >&2
  rollback "wazuh-analysisd -t reported problems with the new configuration."
fi
info "wazuh-analysisd -t: configuration OK"

# ---------------------------------------------------------------- restart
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

grep -q '^WAZUH_USER=.\+' "$WAZUH_DIR/etc/ens_eol.conf" && CRED_OK=true || CRED_OK=false
cat <<EOT

Installed. Next steps:
EOT
$CRED_OK || cat <<EOT
  1. Create the read-only API user (asks for an API admin once) and fill the config:
       bash $WAZUH_DIR/integrations/ens_eol_create_api_user.sh
EOT
cat <<EOT
  2. First run as BASELINE (what exists today is recorded, not escalated):
       $RUN_CMD --dry-run
       $RUN_CMD --baseline
     Skip --baseline if you want an alert for every finding that exists today.
  3. Alerts: 100375 (EOL OS) and 100374 (package 1000+ days) level 12,
     100373 (100-999 days) level 10, 100372 (< 100 days) level 7.
     Already known: 100371 (level 3, daily). Scan done/failed: 100376 / 100377.
EOT
