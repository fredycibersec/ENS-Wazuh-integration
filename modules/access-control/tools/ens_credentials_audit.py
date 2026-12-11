#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module access-control: default-credentials audit.
# ENS op.acc.5 / op.acc.6 (authentication mechanisms) - ISO 27001:2022 5.17, 8.5.
#
# Wazuh ships well-known passwords for its own components (indexer demo users
# admin/admin, kibanaserver/kibanaserver..., Wazuh API wazuh/wazuh, Docker
# images wazuh-wui/MyS3cr37P450r.*-). Installs done step by step, from Docker
# or from old images often keep them, and the indexer listens on all
# interfaces by default: anyone who reaches port 9200 is "admin".
#
# This script only TRIES TO LOG IN with those known pairs (one attempt each,
# read-only calls) and reports which ones still work. It never changes
# anything and never writes a password anywhere: events carry the component
# and the user name only.
#
#   indexer      GET  /_plugins/_security/authinfo    (200 = the pair works)
#   Wazuh API    POST /security/user/authenticate      (200 = the pair works)
#
# One event per component with default credentials (rule 100241, level 12,
# listing the users) and one
# summary per run (100242, or 100243 if a component could not be checked).
# The failed logins it causes are expected; run it weekly, not every minute.
#
# Usage:
#   ens_credentials_audit.py              audit and send events (cron, weekly)
#   ens_credentials_audit.py --dry-run    print the result only
#
# Endpoints: /var/ossec/etc/ens_access.conf (INDEXER_URL, WAZUH_API), or the
# environment variables ENS_INDEXER_URL / ENS_WAZUH_API.
# INDEXER_URL defaults to the first host in /etc/filebeat/filebeat.yml.
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

import argparse
import json
import os
import re
import socket
import sys

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

WAZUH = os.environ.get('WAZUH_DIR', '/var/ossec')
CONF_FILE = os.environ.get('ENS_ACCESS_CONF', f'{WAZUH}/etc/ens_access.conf')
QUEUE = f'{WAZUH}/queue/sockets/queue'
TIMEOUT = 10

# Publicly documented default pairs. Add your own "known bad" ones in
# ens_access.conf (EXTRA_INDEXER_PAIRS / EXTRA_API_PAIRS = user:pass,user:pass)
INDEXER_DEFAULTS = [
    ('admin', 'admin'), ('kibanaserver', 'kibanaserver'), ('kibanaro', 'kibanaro'),
    ('logstash', 'logstash'), ('readall', 'readall'),
    ('snapshotrestore', 'snapshotrestore'), ('anomalyadmin', 'anomalyadmin'),
]
API_DEFAULTS = [
    ('wazuh', 'wazuh'), ('wazuh-wui', 'wazuh-wui'),
    ('wazuh-wui', 'MyS3cr37P450r.*-'),          # wazuh-docker default
]


def log(msg):
    print(f'[ens-access] {msg}', file=sys.stderr)


def load_conf():
    conf = {}
    try:
        with open(CONF_FILE) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    conf[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    # Prefixed on purpose: the Wazuh Docker images already export INDEXER_URL
    # (for Filebeat), which must not override this file.
    for k in ('INDEXER_URL', 'WAZUH_API'):
        if os.environ.get(f'ENS_{k}'):
            conf[k] = os.environ[f'ENS_{k}']
    return conf


def indexer_from_filebeat(path='/etc/filebeat/filebeat.yml'):
    """First host of output.elasticsearch.hosts, with https:// if missing."""
    try:
        text = open(path).read()
    except OSError:
        return None
    m = re.search(r'^\s*hosts:\s*\[?\s*["\']?([^"\',\]\s]+)', text, re.M)
    if not m:
        return None
    host = m.group(1)
    return host if host.startswith('http') else f'https://{host}'


def pairs(defaults, extra):
    out = list(defaults)
    for item in filter(None, (extra or '').split(',')):
        if ':' in item:
            out.append(tuple(item.strip().split(':', 1)))
    return out


def check_indexer(url, candidates):
    """-> (reachable, [users whose default password works])"""
    found, reachable = [], False
    for user, pwd in candidates:
        try:
            r = requests.get(f'{url}/_plugins/_security/authinfo', auth=(user, pwd),
                             verify=False, timeout=TIMEOUT)
        except requests.RequestException as exc:
            log(f'indexer {url} unreachable: {exc}')
            return False, found
        reachable = True
        if r.status_code == 200:
            found.append(user)
    return reachable, found


def check_api(url, candidates):
    found, reachable = [], False
    for user, pwd in candidates:
        try:
            r = requests.post(f'{url}/security/user/authenticate', auth=(user, pwd),
                              verify=False, timeout=TIMEOUT)
        except requests.RequestException as exc:
            log(f'Wazuh API {url} unreachable: {exc}')
            return False, found
        reachable = True
        if r.status_code == 200 and user not in found:
            found.append(user)
    return reachable, found


def send(events):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.connect(QUEUE)
    try:
        for ev in events:
            sock.send(('1:ens-access:' + json.dumps(ev)).encode())
    finally:
        sock.close()


def main():
    ap = argparse.ArgumentParser(description='Default-credentials audit for Wazuh components (ENS op.acc.5/op.acc.6)')
    ap.add_argument('--dry-run', action='store_true', help='print only, send nothing')
    args = ap.parse_args()

    conf = load_conf()
    indexer = conf.get('INDEXER_URL') or indexer_from_filebeat() or 'https://localhost:9200'
    api = conf.get('WAZUH_API') or 'https://localhost:55000'

    results = {
        'indexer': (indexer, *check_indexer(indexer.rstrip('/'),
                                            pairs(INDEXER_DEFAULTS, conf.get('EXTRA_INDEXER_PAIRS')))),
        'wazuh_api': (api, *check_api(api.rstrip('/'),
                                      pairs(API_DEFAULTS, conf.get('EXTRA_API_PAIRS')))),
    }

    events, total = [], 0
    for component, (url, reachable, users) in results.items():
        if users:
            # ONE event per component (not per user): a weekly run must not
            # burn the hourly email quota (email_maxperhour) with 8 alerts.
            total += len(users)
            events.append({'integration': 'ens-access', 'access': {
                'check': 'default_credentials', 'component': component,
                'endpoint': url, 'users': ','.join(users), 'count': str(len(users)),
                'result': 'default_password_works'}})
        print(f'{component:10} {url:35} '
              + ('NOT REACHABLE' if not reachable else
                 f'DEFAULT PASSWORD: {", ".join(users)}' if users else 'ok'))
    unreachable = [c for c, (_, ok, _) in results.items() if not ok]
    events.append({'integration': 'ens-access', 'access': {
        'check': 'audit_summary' if not unreachable else 'audit_incomplete',
        'default_credentials': str(total),
        'not_checked': ','.join(unreachable)}})

    if args.dry_run:
        return 0
    send(events)
    return 1 if total else 0


if __name__ == '__main__':
    sys.exit(main())
