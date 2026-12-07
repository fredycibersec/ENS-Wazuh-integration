#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Loads the ENS rules and SCA policies into a real Wazuh manager (Docker) and
# checks that they do not reduce Wazuh's visibility:
#   1. Rules: every case in cases.json goes through wazuh-logtest with the stock
#      ruleset and with rules/ens_detection_rules.xml added; compare.py fails on
#      any change that is not a declared ENS detection.
#      It also checks rules/ens_rule_map.json against the container's ruleset
#      (every mapped stock rule exists, same level and description).
#   2. SCA: loads the ENS policies the way install.sh does and fails if Wazuh
#      rejects any policy for duplicated check IDs (a rejected policy is never
#      scanned).
#
# Usage: tests/ruleset/run_ruleset_tests.sh [wazuh-manager image]
set -euo pipefail

IMAGE="${1:-wazuh/wazuh-manager:4.14.11}"
NAME="ens-ruleset-test-$$"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "${HERE}/../.." && pwd)"
OUT="$(mktemp -d)"
PY=/var/ossec/framework/python/bin/python3

cleanup() { docker rm -f "${NAME}" >/dev/null 2>&1 || true; rm -rf "${OUT}"; }
trap cleanup EXIT

wexec() { docker exec "${NAME}" "$@"; }

wait_ready() {
  # wazuh-control status exits non-zero when an optional daemon (e.g. clusterd)
  # is stopped, so grep its output inside the container instead of piping it
  # through this script's pipefail.
  for _ in $(seq 1 90); do
    if wexec sh -c '/var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running" &&
                    test -S /var/ossec/queue/sockets/logtest'; then
      sleep 5
      return 0
    fi
    sleep 2
  done
  echo "wazuh-manager did not become ready" >&2
  wexec sh -c '/var/ossec/bin/wazuh-control status' >&2 || true
  wexec tail -n 50 /var/ossec/logs/ossec.log >&2 || true
  return 1
}

restart_manager() {
  # Exit code ignored on purpose (optional daemons); wait_ready fails, with the
  # log, if analysisd does not come back (e.g. invalid rules).
  wexec /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
  sleep 5
  wait_ready
}

echo "▶ Starting ${IMAGE}"
docker run -d --name "${NAME}" "${IMAGE}" >/dev/null
wait_ready
wexec cat /etc/os-release | grep -E '^PRETTY_NAME' || true
docker cp "${HERE}/." "${NAME}:/tmp/ens-tests/"

echo "▶ Rules — stock Wazuh ruleset"
wexec rm -f /var/ossec/etc/rules/ens_detection_rules.xml
restart_manager
wexec "${PY}" /tmp/ens-tests/logtest_client.py /tmp/ens-tests/cases.json > "${OUT}/baseline.json"

echo "▶ Rules — stock ruleset + rules/ens_detection_rules.xml"
docker cp "${REPO}/rules/ens_detection_rules.xml" "${NAME}:/var/ossec/etc/rules/ens_detection_rules.xml"
wexec chown wazuh:wazuh /var/ossec/etc/rules/ens_detection_rules.xml
wexec chmod 660 /var/ossec/etc/rules/ens_detection_rules.xml
restart_manager
if wexec grep -E "ens_detection_rules|Invalid rule|ERROR.*rule" /var/ossec/logs/ossec.log | tail -n 20 | grep -iE "error|invalid"; then
  echo "✗ analysisd reported errors while loading the ENS rules" >&2
  exit 1
fi
wexec "${PY}" /tmp/ens-tests/logtest_client.py /tmp/ens-tests/cases.json > "${OUT}/ens.json"

rules_rc=0
python3 "${HERE}/compare.py" "${HERE}/cases.json" "${OUT}/baseline.json" "${OUT}/ens.json" || rules_rc=$?

echo
echo "▶ rules/ens_rule_map.json against this Wazuh's own ruleset"
docker cp "${NAME}:/var/ossec/ruleset/rules" "${OUT}/wazuh-rules"
python3 "${REPO}/tools/ens_rule_map.py" --check --ruleset "${OUT}/wazuh-rules" || rules_rc=1

echo
echo "▶ SCA — loading the ENS policies as install.sh does"
for f in "${REPO}"/sca/*.yml; do
  docker cp "${f}" "${NAME}:/var/ossec/ruleset/sca/$(basename "${f}")"
done
wexec sh -c 'chown root:wazuh /var/ossec/ruleset/sca/ens_*.yml && chmod 640 /var/ossec/ruleset/sca/ens_*.yml'
wexec sed -i "/<sca>/a\\    <policies>\\n      <policy>ruleset\/sca\/ens_linux.yml<\/policy>\\n      <policy>ruleset\/sca\/ens_windows.yml<\/policy>\\n      <policy>ruleset\/sca\/ens_windows_remote.yml<\/policy>\\n    <\/policies>" /var/ossec/etc/ossec.conf
wexec sh -c ': > /var/ossec/logs/ossec.log'
restart_manager
# SCA validates every policy when wazuh-modulesd starts the module
for _ in $(seq 1 30); do
  wexec grep -q "sca: INFO: Starting Security Configuration Assessment scan\|sca: INFO: Security Configuration Assessment scan finished" /var/ossec/logs/ossec.log && break
  sleep 2
done
echo "SCA messages in ossec.log:"
wexec grep -E "sca: (INFO|WARNING|ERROR)" /var/ossec/logs/ossec.log | sed 's/^/   /' | head -n 40 || true
sca_rc=0
if wexec grep -E "sca: (WARNING|ERROR).*(duplicated|Duplicated)" /var/ossec/logs/ossec.log >/dev/null; then
  echo "✗ Wazuh rejected at least one policy for duplicated IDs: that policy is never scanned" >&2
  sca_rc=1
else
  echo "✓ No duplicated policy or check IDs reported"
fi

exit $(( rules_rc | sca_rc ))
