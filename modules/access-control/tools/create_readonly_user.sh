#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module access-control: READ-ONLY user for the Wazuh dashboard.
# ENS op.acc.3 (segregation of duties) / op.acc.4 (least privilege)
# ISO 27001:2022 5.15, 5.18, 8.2.
#
# For auditors, management, or a second-level team that must SEE alerts and
# dashboards but must not change rules, agents, users or saved objects, and
# so should never log in as 'admin'. It sets up the three layers involved:
#
#   1. Indexer (OpenSearch security): role 'ens_readonly' = read on wazuh-*
#      and on the saved objects (.kibana*), nothing else. Internal user mapped
#      to 'ens_readonly' + 'kibana_read_only' (the Wazuh dashboard ships with
#      opensearch_security.readonly_mode.roles: ["kibana_read_only"], which
#      gives that user a read-only UI).
#   2. Wazuh server API: the dashboard calls the API "run_as" the logged user;
#      a security rule maps that user name to the built-in Wazuh role
#      'readonly'. Without it the Wazuh pages of the dashboard show nothing.
#   3. Checks: the user CAN search alerts and CANNOT write to an index or read
#      the security config (and, if WAZUH_RUNAS_* is given, CAN list agents
#      but CANNOT delete them through the API).
#
# Usage: create_readonly_user.sh <user> [--password <pass>]
#   Indexer admin access, one of:
#     INDEXER_ADMIN_CERT / INDEXER_ADMIN_KEY (default /etc/wazuh-indexer/certs/admin.pem
#                                             and admin-key.pem, if present)
#     INDEXER_ADMIN_USER / INDEXER_ADMIN_PASS
#   INDEXER_URL   (default https://localhost:9200)
#   WAZUH_API     (default https://localhost:55000)
#   WAZUH_ADMIN_USER / WAZUH_ADMIN_PASS   API administrator (asked if missing)
#   WAZUH_RUNAS_USER / WAZUH_RUNAS_PASS   optional: the dashboard's API user
#                                         (wazuh-wui) to test the run_as layer
#
# Idempotent: re-running updates the role, resets the password and keeps
# every other user already mapped to the same roles.
#
# https://github.com/fredycibersec/ENS-Wazuh-integration
set -euo pipefail

U="${1:?usage: create_readonly_user.sh <user> [--password <pass>]}"; shift
PASS=""
[[ "${1:-}" == "--password" ]] && PASS="${2:?missing password}"
[[ "$U" =~ ^[A-Za-z0-9._-]{3,64}$ ]] || { echo "Invalid user name: $U" >&2; exit 2; }

IX="${INDEXER_URL:-https://localhost:9200}"; IX="${IX%/}"
API="${WAZUH_API:-https://localhost:55000}"; API="${API%/}"
PY=python3; [[ -x /var/ossec/framework/python/bin/python3 ]] && PY=/var/ossec/framework/python/bin/python3
ROLE=ens_readonly

ok()   { echo -e "  \033[0;32mOK\033[0m   $*"; }
fail() { echo -e "  \033[0;31mFAIL\033[0m $*"; FAILED=1; }
die()  { echo -e "\033[0;31m[ERROR]\033[0m $*" >&2; exit 1; }
FAILED=0

# --- indexer admin auth --------------------------------------------------------
CERT="${INDEXER_ADMIN_CERT:-/etc/wazuh-indexer/certs/admin.pem}"
KEY="${INDEXER_ADMIN_KEY:-/etc/wazuh-indexer/certs/admin-key.pem}"
if [[ -n "${INDEXER_ADMIN_USER:-}" ]]; then
  IXAUTH=(-u "$INDEXER_ADMIN_USER:${INDEXER_ADMIN_PASS:?INDEXER_ADMIN_PASS missing}")
elif [[ -r "$CERT" && -r "$KEY" ]]; then
  IXAUTH=(--cert "$CERT" --key "$KEY")
else
  die "No indexer admin access: set INDEXER_ADMIN_CERT/KEY or INDEXER_ADMIN_USER/PASS"
fi
ix() { curl -sk "${IXAUTH[@]}" -H 'Content-Type: application/json' "$@"; }

[[ -n "${WAZUH_ADMIN_USER:-}" ]] || read -rp "Wazuh API admin user: " WAZUH_ADMIN_USER
[[ -n "${WAZUH_ADMIN_PASS:-}" ]] || { read -rsp "Password for $WAZUH_ADMIN_USER: " WAZUH_ADMIN_PASS; echo; }

if [[ -z "$PASS" ]]; then
  # indexer password policy: upper, lower, digit, symbol, 8+ chars
  PASS="$("$PY" -c 'import secrets,string as s
print("".join(secrets.choice(s.ascii_letters+s.digits) for _ in range(20))+"aZ9.")')"
  GENERATED=1
fi

echo "1. Indexer ($IX)"
# Role: read-only on Wazuh indices and saved objects. No write, no admin.
R=$(ix -X PUT "$IX/_plugins/_security/api/roles/$ROLE" -d '{
  "description": "ENS read-only: Wazuh alerts/inventory and dashboards, no changes (op.acc.3/op.acc.4)",
  "cluster_permissions": ["cluster_composite_ops_ro"],
  "index_permissions": [
    {"index_patterns": ["wazuh-*"], "allowed_actions": ["read"]},
    {"index_patterns": [".kibana", ".kibana_*"], "allowed_actions": ["read"]}
  ],
  "tenant_permissions": [
    {"tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"]}
  ]}')
grep -qE '"status":"(OK|CREATED)"' <<<"$R" || die "creating role $ROLE: $R"
ok "role $ROLE"

R=$(ix -X PUT "$IX/_plugins/_security/api/internalusers/$U" \
  -d "{\"password\":\"$PASS\",\"description\":\"ENS read-only user\"}")
grep -qE '"status":"(OK|CREATED)"' <<<"$R" || die "creating user $U: $R"
grep -q CREATED <<<"$R" && ok "internal user $U created" || ok "internal user $U existed: password reset"

# Add the user to a role mapping, keeping everything already mapped there
map_user() {
  local role="$1" cur new
  cur=$(ix "$IX/_plugins/_security/api/rolesmapping/$role")
  new=$("$PY" -c "import json,sys
d=json.loads(sys.argv[1]).get('$role') or {}
m={k:d.get(k,[]) for k in ('backend_roles','hosts','users')}
m['users']=sorted(set(m['users'])|{'$U'})
print(json.dumps(m))" "$cur") || die "reading mapping $role: $cur"
  R=$(ix -X PUT "$IX/_plugins/_security/api/rolesmapping/$role" -d "$new")
  grep -qE '"status":"(OK|CREATED)"' <<<"$R" || die "mapping $role: $R"
  ok "$U mapped to $role"
}
map_user "$ROLE"
map_user kibana_read_only

echo "2. Wazuh server API ($API)"
TOKEN=$(curl -sk -u "$WAZUH_ADMIN_USER:$WAZUH_ADMIN_PASS" -X POST "$API/security/user/authenticate?raw=true")
[[ ${#TOKEN} -gt 50 ]] || die "cannot authenticate as $WAZUH_ADMIN_USER on $API"
H=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
j() { "$PY" -c "import sys,json
d=json.load(sys.stdin)
$1" 2>/dev/null || true; }
WROLE=$(curl -sk "$API/security/roles?limit=500" "${H[@]}" \
  | j "print([r['id'] for r in d['data']['affected_items'] if r['name']=='readonly'][0])")
[[ -n "$WROLE" ]] || die "built-in Wazuh role 'readonly' not found"
RNAME="ens_readonly_$U"
RID=$(curl -sk -X POST "$API/security/rules" "${H[@]}" \
  -d "{\"name\":\"$RNAME\",\"rule\":{\"FIND\":{\"user_name\":\"$U\"}}}" \
  | j "print(d['data']['affected_items'][0]['id'])")
[[ -n "$RID" ]] || RID=$(curl -sk "$API/security/rules?limit=500" "${H[@]}" \
  | j "print([r['id'] for r in d['data']['affected_items'] if r['name']=='$RNAME'][0])")
[[ -n "$RID" ]] || die "could not create security rule $RNAME"
curl -sk -X POST "$API/security/roles/$WROLE/rules?rule_ids=$RID" "${H[@]}" -o /dev/null
ok "security rule $RNAME (user_name=$U) -> Wazuh role readonly (id $WROLE)"

echo "3. Checks (as $U)"
sleep 2   # security config is reloaded asynchronously
c() { curl -sk -u "$U:$PASS" -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' "$@"; }
s=$(c "$IX/wazuh-alerts-*/_search?size=0");                     [[ $s == 200 ]] && ok "search alerts: $s" || fail "search alerts: $s (want 200)"
s=$(c -X POST "$IX/wazuh-alerts-ens-write-test/_doc" -d '{}');   [[ $s == 403 ]] && ok "write to an index denied: $s" || fail "write to an index: $s (want 403)"
s=$(c -X POST "$IX/.kibana/_doc" -d '{}');                       [[ $s == 403 ]] && ok "write saved objects denied: $s" || fail "write saved objects: $s (want 403)"
s=$(c "$IX/_plugins/_security/api/internalusers");               [[ $s == 403 ]] && ok "read security config denied: $s" || fail "read security config: $s (want 403)"
if [[ -n "${WAZUH_RUNAS_USER:-}" ]]; then
  T=$(curl -sk -u "$WAZUH_RUNAS_USER:${WAZUH_RUNAS_PASS:-}" -X POST "$API/security/user/authenticate/run_as?raw=true" \
      -H 'Content-Type: application/json' -d "{\"user_name\":\"$U\"}")
  s=$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $T" "$API/agents?limit=1")
  [[ $s == 200 ]] && ok "API run_as: list agents: $s" || fail "API run_as: list agents: $s (want 200)"
  s=$(curl -sk -o /dev/null -w '%{http_code}' -X DELETE -H "Authorization: Bearer $T" \
      "$API/agents?agents_list=999&status=all&older_than=0s")
  [[ $s == 403 ]] && ok "API run_as: delete agents denied: $s" || fail "API run_as: delete agents: $s (want 403)"
else
  echo "  (set WAZUH_RUNAS_USER/PASS = the dashboard's API user to also test the API layer)"
fi

echo
[[ ${GENERATED:-0} == 1 ]] && echo "Password for $U: $PASS   (store it now; it is not saved anywhere)"
[[ $FAILED == 0 ]] && echo "Read-only user '$U' ready. Log in to the Wazuh dashboard with it." \
                   || { echo "Some checks FAILED: review the output above." >&2; exit 1; }
