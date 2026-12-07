#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Runs every case in cases.json through wazuh-logtest (the analysisd logtest
socket) and prints the result as JSON.

Meant to run *inside* a wazuh-manager container, with Wazuh's bundled Python:
    /var/ossec/framework/python/bin/python3 logtest_client.py cases.json

Each case gets its own logtest session, so the ruleset on disk at that moment
is loaded fresh and frequency rules (if_matched_sid) only see that case's
events. A case with "repeat": N sends the same log N times in one session and
records the rule that fired on every repetition.
"""
import json
import socket
import struct
import sys
import time

SOCKET = "/var/ossec/queue/sockets/logtest"


def request(payload, retries=30):
    data = json.dumps(payload).encode()
    for attempt in range(retries):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(SOCKET)
            break
        except OSError:
            if attempt == retries - 1:
                raise
            time.sleep(2)
    try:
        s.sendall(struct.pack("<I", len(data)) + data)
        size = struct.unpack("<I", s.recv(4, socket.MSG_WAITALL))[0]
        return json.loads(s.recv(size, socket.MSG_WAITALL))
    finally:
        s.close()


def run_case(case):
    token, fired = None, []
    for _ in range(int(case.get("repeat", 1))):
        params = {"event": case["log"], "log_format": case.get("log_format", "syslog"),
                  "location": case.get("location", "/var/log/auth.log")}
        if token:
            params["token"] = token
        resp = request({"version": 1, "origin": {"name": "ens-ruleset-test", "module": "framework"},
                        "command": "log_processing", "parameters": params})
        if resp.get("error", 0) != 0:
            raise RuntimeError(f"logtest error for {case['name']}: {resp}")
        data = resp["data"]
        token = data.get("token", token)
        rule = (data.get("output") or {}).get("rule") or {}
        fired.append({
            "id": rule.get("id"),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups", []),
            "mitre": (rule.get("mitre") or {}).get("id", []),
            "alert": bool(data.get("alert")),
        })
    if token:   # close the session so it does not count against the session limit
        try:
            request({"version": 1, "origin": {"name": "ens-ruleset-test", "module": "framework"},
                     "command": "remove_session", "parameters": {"token": token}})
        except Exception:
            pass
    return fired


def main():
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    out = {c["name"]: run_case(c) for c in cases}
    json.dump(out, sys.stdout, indent=1, ensure_ascii=False)


if __name__ == "__main__":
    main()
