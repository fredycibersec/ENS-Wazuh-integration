#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module eol-software: creates a READ-ONLY Wazuh API user for the EOL
# detector (least privilege, ENS op.acc.4): policy agent:read + syscollector:read
# on all agents -> role -> user. Then checks it CAN read agents and CANNOT
# delete them, and writes the credentials to /var/ossec/etc/ens_eol.conf.
#
# Usage: create_api_user.sh [new_user]
#   Admin credentials are asked interactively, or taken from the environment:
#   WAZUH_ADMIN_USER / WAZUH_ADMIN_PASS. API URL: WAZUH_API (https://localhost:55000).
#
# Idempotent: existing user/policy/role are reused. Wazuh refuses to create a
# policy whose CONTENT already exists (error 4009) under any name, so the
# existing one is looked up by content.
set -euo pipefail

WAZUH_DIR="${WAZUH_DIR:-/var/ossec}"
API="${WAZUH_API:-https://localhost:55000}"
NEW_USER="${1:-ens_eol_detector}"
CONF="$WAZUH_DIR/etc/ens_eol.conf"
POLICY_NAME="ens_eol_read"; ROLE_NAME="ens_eol_reader"
POLICY='{"actions":["agent:read","syscollector:read"],"resources":["agent:id:*"],"effect":"allow"}'
PY="$WAZUH_DIR/framework/python/bin/python3"; [[ -x "$PY" ]] || PY=python3

ADMIN_USER="${WAZUH_ADMIN_USER:-}"; ADMIN_PASS="${WAZUH_ADMIN_PASS:-}"
[[ -n "$ADMIN_USER" ]] || read -rp "Wazuh API admin user: " ADMIN_USER
[[ -n "$ADMIN_PASS" ]] || { read -rsp "Password for $ADMIN_USER: " ADMIN_PASS; echo; }

# Wazuh API password policy: 8-64 chars, upper, lower, digit and symbol
NEW_PASS="$("$PY" -c 'import secrets,string as s
a=s.ascii_letters+s.digits
print("".join(secrets.choice(a) for _ in range(20))+"aZ9.")')"

j() { "$PY" -c "import sys,json
d=json.load(sys.stdin)
$1" 2>/dev/null || true; }

TOKEN=$(curl -sk -u "$ADMIN_USER:$ADMIN_PASS" -X POST "$API/security/user/authenticate?raw=true")
[[ ${#TOKEN} -gt 50 ]] || { echo "ERROR: cannot authenticate as $ADMIN_USER on $API" >&2; exit 1; }
H=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")

USER_ID=$(curl -sk -X POST "$API/security/users" "${H[@]}" \
  -d "{\"username\":\"$NEW_USER\",\"password\":\"$NEW_PASS\"}" | j "print(d['data']['affected_items'][0]['id'])")
if [[ -z "$USER_ID" ]]; then
  USER_ID=$(curl -sk "$API/security/users?search=$NEW_USER" "${H[@]}" \
    | j "print([u['id'] for u in d['data']['affected_items'] if u['username']=='$NEW_USER'][0])")
  [[ -n "$USER_ID" ]] || { echo "ERROR: could not create user $NEW_USER" >&2; exit 1; }
  # Existing user: set a new password so the detector can use it
  curl -sk -X PUT "$API/security/users/$USER_ID" "${H[@]}" -d "{\"password\":\"$NEW_PASS\"}" -o /dev/null
  echo "  user '$NEW_USER' already existed (id $USER_ID): password reset"
else
  echo "  user '$NEW_USER' created (id $USER_ID)"
fi

POLICY_ID=$(curl -sk -X POST "$API/security/policies" "${H[@]}" \
  -d "{\"name\":\"$POLICY_NAME\",\"policy\":$POLICY}" | j "print(d['data']['affected_items'][0]['id'])")
if [[ -z "$POLICY_ID" ]]; then
  POLICY_ID=$(curl -sk "$API/security/policies?limit=500" "${H[@]}" | j "
want=json.loads('$POLICY')
norm=lambda p:(sorted(p['actions']),sorted(p['resources']),p['effect'])
print([p['id'] for p in d['data']['affected_items'] if norm(p['policy'])==norm(want)][0])")
  echo "  equivalent policy already existed (id $POLICY_ID)"
else
  echo "  policy '$POLICY_NAME' created (id $POLICY_ID)"
fi

ROLE_ID=$(curl -sk -X POST "$API/security/roles" "${H[@]}" -d "{\"name\":\"$ROLE_NAME\"}" \
  | j "print(d['data']['affected_items'][0]['id'])")
if [[ -z "$ROLE_ID" ]]; then
  ROLE_ID=$(curl -sk "$API/security/roles?limit=500" "${H[@]}" \
    | j "print([r['id'] for r in d['data']['affected_items'] if r['name']=='$ROLE_NAME'][0])")
fi
[[ -n "$POLICY_ID" && -n "$ROLE_ID" ]] || { echo "ERROR: policy=$POLICY_ID role=$ROLE_ID" >&2; exit 1; }
curl -sk -X POST "$API/security/roles/$ROLE_ID/policies?policy_ids=$POLICY_ID" "${H[@]}" -o /dev/null
curl -sk -X POST "$API/security/users/$USER_ID/roles?role_ids=$ROLE_ID" "${H[@]}" -o /dev/null
echo "  linked: policy $POLICY_ID -> role $ROLE_ID ($ROLE_NAME) -> user $USER_ID"

# Prove least privilege: can read, cannot delete
# Wazuh revokes every token of a user when its roles change, with 1-second
# granularity: a token issued in the same second as the link is born revoked
# (HTTP 401). Hence the pause and retry.
for try in 1 2 3; do
  sleep 2
  T2=$(curl -sk -u "$NEW_USER:$NEW_PASS" -X POST "$API/security/user/authenticate?raw=true")
  READ=$(curl -sk -H "Authorization: Bearer $T2" "$API/agents?limit=1" -o /dev/null -w '%{http_code}')
  [[ "$READ" == "401" ]] || break
done
DEL=$(curl -sk -X DELETE -H "Authorization: Bearer $T2" \
  "$API/agents?agents_list=999&status=all&older_than=0s" -o /dev/null -w '%{http_code}')
echo "  check: read agents -> HTTP $READ (want 200) | delete agents -> HTTP $DEL (want 403)"
[[ "$READ" == "200" && "$DEL" == "403" ]] || { echo "ERROR: permissions are not as expected" >&2; exit 1; }

if [[ -f "$CONF" && -w "$CONF" ]]; then
  sed -i "s|^WAZUH_API=.*|WAZUH_API=$API|; s|^WAZUH_USER=.*|WAZUH_USER=$NEW_USER|; s|^WAZUH_PASS=.*|WAZUH_PASS=$NEW_PASS|" "$CONF"
  chown root:wazuh "$CONF" 2>/dev/null || true; chmod 640 "$CONF"
  echo "  credentials written to $CONF"
else
  echo "  put in $CONF:  WAZUH_USER=$NEW_USER  WAZUH_PASS=$NEW_PASS"
fi
