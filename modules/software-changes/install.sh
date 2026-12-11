#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module software-changes — installer (Wazuh manager 4.x).
# Alerts on software installed/removed on Windows and Linux agents, without
# alerting on updates. ENS op.exp.1 / op.exp.2 / op.exp.5.
#
# Usage: sudo bash install.sh [--yes] [--no-restart] [--dry-run]
#   --yes         do not ask before restarting the manager
#   --no-restart  install everything but do not restart (do it yourself later)
#   --dry-run     only run the pre-flight checks
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

set -euo pipefail

WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OSSEC_CONF="$WAZUH_DIR/etc/ossec.conf"
RULES_FILE="ens_software_changes_rules.xml"
DECODERS_FILE="ens_apt_history_decoders.xml"
GROUP="ens-software"
CRON_FILE="/etc/cron.d/ens-software-flush"
MARK_BEGIN="<!-- ENS module software-changes: BEGIN -->"
MARK_END="<!-- ENS module software-changes: END -->"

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
[[ "$VERSION" =~ ^v4\. ]] || die "Wazuh 4.x required (found ${VERSION:-unknown}). Wazuh 5 has no XML ruleset."
[[ -x "$WAZUH_DIR/framework/python/bin/python3" ]] || die "Wazuh embedded Python not found."
info "Wazuh manager $VERSION"

# Rule IDs used by this module must be free (ignoring our own file on re-install)
OUR_IDS=$(grep -oP 'rule id="\K\d+' "$HERE/rules/$RULES_FILE" | sort -u)
CLASH=""
for f in "$WAZUH_DIR"/etc/rules/*.xml; do
  [[ "$(basename "$f")" == "$RULES_FILE" ]] && continue
  for id in $(grep -oP '<rule\s+id="\K\d+' "$f" 2>/dev/null || true); do
    grep -qx "$id" <<<"$OUR_IDS" && CLASH+=" $id($(basename "$f"))"
  done
done
[[ -z "$CLASH" ]] || die "Rule IDs already in use:$CLASH. Renumber rules/$RULES_FILE (and keep the groups) before installing."
for d in $(grep -oP '<decoder name="\K[^"]+' "$HERE/decoders/$DECODERS_FILE"); do
  if grep -l "<decoder name=\"$d\"" "$WAZUH_DIR"/etc/decoders/*.xml "$WAZUH_DIR"/ruleset/decoders/*.xml 2>/dev/null \
       | grep -v "/$DECODERS_FILE$" | grep -q .; then
    die "Decoder name '$d' already exists."
  fi
done
info "Pre-flight OK: rule IDs $(head -1 <<<"$OUR_IDS")-$(tail -1 <<<"$OUR_IDS") and decoder names are free."
$DRY && { info "Dry run: nothing changed."; exit 0; }

# ---------------------------------------------------------------- install
BACKUP="$WAZUH_DIR/backup/ens-software-$(date +%Y%m%d%H%M%S)"
mkdir -p "$BACKUP"
cp -p "$OSSEC_CONF" "$BACKUP/ossec.conf"
info "Backup of ossec.conf in $BACKUP"

rollback() {
  warn "Rolling back..."
  cp -p "$BACKUP/ossec.conf" "$OSSEC_CONF"
  rm -f "$WAZUH_DIR/etc/rules/$RULES_FILE" "$WAZUH_DIR/etc/decoders/$DECODERS_FILE" "$CRON_FILE"
  die "$1"
}

install -o root -g wazuh -m 640 "$HERE/rules/$RULES_FILE"       "$WAZUH_DIR/etc/rules/$RULES_FILE"
install -o root -g wazuh -m 640 "$HERE/decoders/$DECODERS_FILE" "$WAZUH_DIR/etc/decoders/$DECODERS_FILE"
install -o root -g wazuh -m 750 "$HERE/integrations/custom-ens-software"    "$WAZUH_DIR/integrations/custom-ens-software"
install -o root -g wazuh -m 750 "$HERE/integrations/custom-ens-software.py" "$WAZUH_DIR/integrations/custom-ens-software.py"
install -o root -g wazuh -m 750 "$HERE/tools/ens_software_flush.py"         "$WAZUH_DIR/integrations/ens_software_flush.py"
if [[ -f "$WAZUH_DIR/etc/ens_software.conf" ]]; then
  info "Keeping existing $WAZUH_DIR/etc/ens_software.conf"
else
  install -o root -g wazuh -m 640 "$HERE/etc/ens_software.conf" "$WAZUH_DIR/etc/ens_software.conf"
fi
# integratord runs as 'wazuh': the spool must be writable by it
SPOOL="$WAZUH_DIR/logs/ens_software_spool.jsonl"
touch "$SPOOL"; chown wazuh:wazuh "$SPOOL"; chmod 660 "$SPOOL"

# <integration> block, once, between markers (idempotent)
if ! grep -qF "$MARK_BEGIN" "$OSSEC_CONF"; then
  BLOCK="  $MARK_BEGIN
  <integration>
    <name>custom-ens-software</name>
    <group>ens_software_spool</group>
    <alert_format>json</alert_format>
  </integration>
  $MARK_END"
  # insert before the LAST </ossec_config>
  last=$(grep -n '</ossec_config>' "$OSSEC_CONF" | tail -1 | cut -d: -f1)
  [[ -n "$last" ]] || rollback "No </ossec_config> in $OSSEC_CONF"
  { head -n $((last - 1)) "$OSSEC_CONF"; echo "$BLOCK"; tail -n +"$last" "$OSSEC_CONF"; } > "$OSSEC_CONF.ens.tmp"
  cat "$OSSEC_CONF.ens.tmp" > "$OSSEC_CONF"; rm -f "$OSSEC_CONF.ens.tmp"   # keeps owner/mode
  info "Integration custom-ens-software added to ossec.conf"
else
  info "Integration already in ossec.conf"
fi

# Agent group with the Linux package-manager logs (created on disk; the manager registers it)
GDIR="$WAZUH_DIR/etc/shared/$GROUP"
mkdir -p "$GDIR"
install -m 640 "$HERE/agent-group/agent.conf" "$GDIR/agent.conf"
chown -R wazuh:wazuh "$GDIR"; chmod 770 "$GDIR"
info "Agent group '$GROUP' ready (assign agents with: agent_groups -a -i <ID> -g $GROUP -q)"

# Cron: the flusher, every 5 minutes
FLUSH_CMD="$WAZUH_DIR/framework/python/bin/python3 $WAZUH_DIR/integrations/ens_software_flush.py"
if [[ -d /etc/cron.d ]] && { command -v cron || command -v crond; } >/dev/null 2>&1; then
  cat > "$CRON_FILE" <<EOF
# ENS module software-changes (https://github.com/fredycibersec/ENS-Wazuh-integration)
*/5 * * * * root $FLUSH_CMD
EOF
  chmod 644 "$CRON_FILE"
  info "Cron $CRON_FILE installed"
else
  warn "No cron daemon here (e.g. Wazuh in Docker). Run every 5 minutes from the host or a"
  warn "systemd timer:  $FLUSH_CMD   (docker: docker exec <manager> $FLUSH_CMD)"
fi

# ---------------------------------------------------------------- validate
# wazuh-analysisd -t exits 0 even when it cannot read a rules file: read the output.
OUT=$("$WAZUH_DIR/bin/wazuh-analysisd" -t 2>&1 || true)
if grep -E "ERROR|CRITICAL" <<<"$OUT" >/dev/null || grep -E "WARNING.*(ens_|$RULES_FILE|$DECODERS_FILE|1003[56]|7612|7613)" <<<"$OUT" >/dev/null; then
  echo "$OUT" | grep -E "WARNING|ERROR|CRITICAL" >&2
  rollback "wazuh-analysisd -t reported problems with the new configuration."
fi
info "wazuh-analysisd -t: configuration OK"

# ---------------------------------------------------------------- restart
if $RESTART; then
  if ! $YES; then
    read -rp "Restart the Wazuh manager now (stops event processing for a few seconds)? [y/N] " ans
    [[ "${ans,,}" == "y" ]] || RESTART=false
  fi
fi
if $RESTART; then
  "$WAZUH_DIR/bin/wazuh-control" restart >/dev/null 2>&1 || die "Restart failed: check $WAZUH_DIR/logs/ossec.log"
  info "Manager restarted."
else
  warn "Restart the manager to load the rules and the integration: $WAZUH_DIR/bin/wazuh-control restart"
fi

cat <<EOF

Installed. Next steps:
  1. Assign Linux agents to the group (Windows agents need nothing):
       $WAZUH_DIR/bin/agent_groups -a -i <AGENT_ID> -g $GROUP -q
  2. Alerts: rule 100361/100362 (Windows) and 100363 (Linux), level 10.
     Raw events: 100351-100357 (level 3). Bursts set aside: 100364.
  3. Optional HTML email: edit $WAZUH_DIR/etc/ens_software.conf
  4. Check what the flusher would do: $WAZUH_DIR/framework/python/bin/python3 \\
       $WAZUH_DIR/integrations/ens_software_flush.py --dry-run
EOF
