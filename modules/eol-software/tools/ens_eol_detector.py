#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module eol-software: end-of-life software detector.
# ENS op.exp.4 (maintenance and security updates) / ISO 27001:2022 8.8.
#
# Crosses the syscollector inventory (Wazuh API: OS + packages of every agent)
# with https://endoflife.date and sends one event per finding to analysisd
# (rules 100370-100377). No <localfile> and no ossec.conf change needed.
#
# Based on https://wazuh.com/blog/monitoring-end-of-life-software-with-wazuh/
# with these changes:
#   - Windows coverage (the API returns no 'platform' for Windows; cycles are
#     '10-22h2-w'/'11-23h2-e', not major.minor).
#   - Three-part cycles (OpenSSL 1.1.0 / 1.1.1 are different branches).
#   - State file: each finding carries eol.status = new|changed|known|baseline.
#     Only new/changed findings are escalated, so a nightly run does not send
#     the same alert every night forever.
#   - If the OS of an agent is already EOL its packages are not listed one by
#     one (counted in eol.suppressed_packages): the fix is the same, migrate.
#   - eol.risk band (keyword), because the JSON decoder indexes every field as
#     a string and days_past_eol cannot be sorted or aggregated in a dashboard.
#   - Disk cache of endoflife.date (24 h; stale cache is used when offline).
#
# Usage:
#   ens_eol_detector.py               normal run (cron, once a day)
#   ens_eol_detector.py --baseline    first run: mark current findings as known
#   ens_eol_detector.py --dry-run     print findings, send and write nothing
#   ens_eol_detector.py --agent 012   only one agent
#
# Settings: /var/ossec/etc/ens_eol.conf (API URL, user, password, CA bundle).
# Use a least-privilege API user (agent:read + syscollector:read):
#   modules/eol-software/tools/create_api_user.sh
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

import argparse
import json
import os
import re
import socket
import sys
import time
from datetime import datetime, timezone

import requests
import urllib3

WAZUH = os.environ.get('WAZUH_DIR', '/var/ossec')
CONF_FILE = os.environ.get('ENS_EOL_CONF', f'{WAZUH}/etc/ens_eol.conf')
MAPPINGS_FILE = os.environ.get('ENS_EOL_MAPPINGS', f'{WAZUH}/etc/ens_eol_mappings.json')
DATA_DIR = f'{WAZUH}/logs/ens_eol'
FINDINGS_LOG = f'{DATA_DIR}/findings.jsonl'      # evidence, not read by Wazuh
STATE_FILE = f'{DATA_DIR}/state.json'
CACHE_FILE = f'{DATA_DIR}/endoflife_cache.json'
QUEUE = f'{WAZUH}/queue/sockets/queue'

EOL_API = 'https://endoflife.date/api/{}.json'
CACHE_TTL = 86400
PAGE_SIZE = 500
HTTP_TIMEOUT = 30


def log(msg):
    print(f'[ens-eol] {msg}', file=sys.stderr)


def load_conf(path):
    """KEY=VALUE file; ENS_EOL_<KEY> environment variables win."""
    conf = {}
    try:
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith('#') and '=' in line:
                    k, v = line.split('=', 1)
                    conf[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    # ENS_EOL_-prefixed so that unrelated variables of the host or of the
    # Wazuh Docker images never override this file.
    for k in ('WAZUH_API', 'WAZUH_USER', 'WAZUH_PASS', 'WAZUH_CA_BUNDLE'):
        if os.environ.get(f'ENS_EOL_{k}'):
            conf[k] = os.environ[f'ENS_EOL_{k}']
    missing = [k for k in ('WAZUH_API', 'WAZUH_USER', 'WAZUH_PASS') if not conf.get(k)]
    if missing:
        raise SystemExit(f'Missing {", ".join(missing)} in {path}')
    return conf


def today():
    return datetime.now(timezone.utc).date()


def normalize_version(raw):
    """Distro package version -> upstream version.
    2:8.2+93+0~2022.45 -> 8.2 | 1.1.0f-3+deb9u1 -> 1.1.0 | 18.20.8-1nodesource1 -> 18.20.8"""
    if not raw:
        return None
    v = re.sub(r'^\d+:', '', str(raw).strip())   # Debian epoch
    v = re.split(r'[~+]', v)[0].split('-')[0]
    m = re.match(r'(\d+(?:\.\d+)*)', v)
    return m.group(1) if m else None


def match_cycle(version, cycles):
    """Most specific endoflife.date cycle that prefixes the version.
    '18.20.8' in ['22','20','18'] -> '18'; '1.1.0' in ['3.0','1.1.1','1.1.0'] -> '1.1.0'"""
    if not version:
        return None
    vparts = version.split('.')
    best = None
    for cycle in cycles:
        cparts = str(cycle).split('.')
        if len(cparts) <= len(vparts) and cparts == vparts[:len(cparts)]:
            if best is None or len(cparts) > len(str(best).split('.')):
                best = cycle
    return best


def days_past_eol(info):
    """endoflife.date 'eol' is an ISO date, true or false. Returns days > 0 or None."""
    value = info.get('eol')
    if not isinstance(value, str):
        return None
    try:
        d = datetime.strptime(value, '%Y-%m-%d').date()
    except ValueError:
        return None
    days = (today() - d).days
    return days if days > 0 else None


def risk_band(days):
    """Keyword band (sortable in dashboards). Same cut-offs as the rules."""
    if days >= 1000:
        return '1-critical'
    if days >= 365:
        return '2-high'
    if days >= 100:
        return '3-medium'
    return '4-recent'


def chown_wazuh(path, mode=0o640):
    try:
        import grp
        import pwd
        os.chown(path, pwd.getpwnam('wazuh').pw_uid, grp.getgrnam('wazuh').gr_gid)
        os.chmod(path, mode)
    except (KeyError, PermissionError, OSError):
        pass


class EolCatalog:
    """endoflife.date with a disk cache."""

    def __init__(self):
        self.mem, self.dirty = {}, False
        try:
            with open(CACHE_FILE) as fh:
                self.disk = json.load(fh)
        except (OSError, ValueError):
            self.disk = {}

    def get(self, product):
        if product in self.mem:
            return self.mem[product]
        entry = self.disk.get(product)
        if entry and time.time() - entry.get('fetched', 0) < CACHE_TTL:
            self.mem[product] = entry['cycles']
            return entry['cycles']
        try:
            resp = requests.get(EOL_API.format(product), timeout=HTTP_TIMEOUT)
            if resp.status_code == 404:
                log(f'unknown product on endoflife.date: {product} (fix the mappings)')
                cycles = []
            else:
                resp.raise_for_status()
                cycles = resp.json()
            self.disk[product] = {'fetched': time.time(), 'cycles': cycles}
            self.dirty = True
        except Exception as exc:
            # Offline: yesterday's data is better than not checking at all
            cycles = entry['cycles'] if entry else []
            log(f'endoflife.date unreachable for {product} ({exc}); '
                + ('using stale cache' if entry else 'no data'))
        self.mem[product] = cycles
        return cycles

    def cycle(self, product, cycle):
        return next((c for c in self.get(product) if str(c.get('cycle')) == str(cycle)), None)

    def save(self):
        if self.dirty:
            tmp = CACHE_FILE + '.tmp'
            with open(tmp, 'w') as fh:
                json.dump(self.disk, fh)
            os.replace(tmp, CACHE_FILE)
            chown_wazuh(CACHE_FILE)


class WazuhApi:
    def __init__(self, conf):
        self.base = conf['WAZUH_API'].rstrip('/')
        self.auth = (conf['WAZUH_USER'], conf['WAZUH_PASS'])
        ca = conf.get('WAZUH_CA_BUNDLE', '')
        if ca and os.path.exists(ca):
            self.verify = ca
        else:
            self.verify = False
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self.token = None

    def login(self):
        r = requests.post(f'{self.base}/security/user/authenticate?raw=true',
                          auth=self.auth, verify=self.verify, timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        self.token = r.text.strip()

    def get(self, path, params=None):
        for attempt in (1, 2):
            if self.token is None:
                self.login()
            r = requests.get(self.base + path, params=params, verify=self.verify,
                             headers={'Authorization': f'Bearer {self.token}'},
                             timeout=HTTP_TIMEOUT)
            if r.status_code == 401 and attempt == 1:
                self.token = None          # expired token: log in again once
                continue
            r.raise_for_status()
            return r.json().get('data', {})

    def paged(self, path, params):
        items, offset = [], 0
        while True:
            data = self.get(path, dict(params, limit=PAGE_SIZE, offset=offset))
            batch = data.get('affected_items', [])
            items.extend(batch)
            offset += len(batch)
            if not batch or offset >= data.get('total_affected_items', 0):
                return items

    def agents(self):
        return self.paged('/agents', {'status': 'active,disconnected',
                                      'select': 'id,name,ip,status'})

    def os_info(self, agent_id):
        items = self.get(f'/syscollector/{agent_id}/os').get('affected_items', [])
        return (items[0].get('os') or {}) if items else None

    def packages(self, agent_id):
        return self.paged(f'/syscollector/{agent_id}/packages',
                          {'select': 'name,version,vendor'})


def windows_candidates(osi, maps):
    """(product, [cycle candidates]) for Windows. -e = Enterprise/Education/IoT,
    -w = Home/Pro; they reach end of life on different dates."""
    lname = (osi.get('name') or '').lower()
    build = str(osi.get('build') or osi.get('version') or '').split('.')[0]
    display = (osi.get('display_version') or '').lower()
    if 'server' in lname:
        cycle = maps.get('windows_server_builds', {}).get(build) or display
        if not cycle:
            m = re.search(r'server\s+(\d{4}(?:\s*r2)?)', lname)
            cycle = m.group(1).replace(' ', '-') if m else None
        return 'windows-server', [cycle] if cycle else []
    m = re.search(r'windows\s+(\d+)', lname)
    release = display or maps.get('windows_builds', {}).get(build)
    if not m or not release:
        return 'windows', []
    order = ['-e', '-w', ''] if any(k in lname for k in ('enterprise', 'education', 'iot')) \
        else ['-w', '-e', '']
    return 'windows', [f'{m.group(1)}-{release}{s}' for s in order]


def resolve_os(osi, maps, catalog):
    """-> (product, cycle) or None."""
    name, version = (osi.get('name') or '').strip(), (osi.get('version') or '').strip()
    if 'windows' in name.lower():
        product, cands = windows_candidates(osi, maps)
    else:
        # Longest matching prefix wins: 'centos stream' before 'centos'
        keys = sorted((k for k in maps['os'] if name.lower().startswith(k)), key=len)
        product = maps['os'][keys[-1]] if keys else None
        # The API returns '12 (bookworm)', '24.04.4 LTS', '9.4 (Blue Onyx)'
        clean = re.sub(r'\s*\([^)]*\)', '', version)
        clean = re.sub(r'\s*LTS\s*$', '', clean, flags=re.I).strip()
        parts = clean.split('.')
        cands = ['.'.join(parts[:2]), parts[0], clean]
    if not product:
        return None
    known = {str(c.get('cycle')) for c in catalog.get(product)}
    cycle = next((c for c in cands if c in known), None)
    return (product, cycle) if cycle else None


def make_finding(kind, agent, product, version, info, days, extra=None):
    e = {
        'type': kind,
        'product': product,
        'version': version or '',
        'cycle': str(info.get('cycle')),
        'eol_date': info.get('eol') if isinstance(info.get('eol'), str) else 'unknown',
        'days_past_eol': str(days),             # string on purpose (see risk)
        'risk': risk_band(days),
        'latest_supported': str(info.get('latest') or ''),
        'agent_id': agent['id'],
        'agent_name': agent.get('name', ''),
        'agent_ip': agent.get('ip', ''),
        # A disconnected agent's inventory may be weeks old: keep it visible
        'agent_status': agent.get('status', 'unknown'),
    }
    if isinstance(info.get('extendedSupport'), str):
        e['extended_support_until'] = info['extendedSupport']
    e.update(extra or {})
    return {'integration': 'ens-eol', 'eol': e}


def collect(api, catalog, maps, only_agent=None):
    findings = []
    agents = [a for a in api.agents() if not only_agent or a['id'] == only_agent]
    log(f'agents to check: {len(agents)}')
    for agent in agents:
        os_finding = None
        try:
            osi = api.os_info(agent['id'])
        except Exception as exc:
            log(f'agent {agent["id"]}: no OS inventory ({exc})')
            osi = None
        if osi:
            resolved = resolve_os(osi, maps, catalog)
            if resolved:
                info = catalog.cycle(*resolved)
                days = days_past_eol(info) if info else None
                if days:
                    os_finding = make_finding('os', agent, resolved[0], osi.get('version'),
                                              info, days, {'os_name': osi.get('name', '')})
                    findings.append(os_finding)
            else:
                log(f'agent {agent["id"]}: OS not mapped ({osi.get("name")} {osi.get("version")})')

        try:
            packages = api.packages(agent['id'])
        except Exception as exc:
            log(f'agent {agent["id"]}: no package inventory ({exc})')
            packages = []
        by_key = {}           # one finding per product+cycle (openssl + libssl3...)
        for pkg in packages:
            slug = maps['products'].get((pkg.get('name') or '').lower().split(':')[0])
            version = normalize_version(pkg.get('version'))
            if not slug or not version:
                continue
            cycles = catalog.get(slug)
            cycle = match_cycle(version, [c.get('cycle') for c in cycles])
            info = catalog.cycle(slug, cycle) if cycle is not None else None
            days = days_past_eol(info) if info else None
            if not days:
                continue
            f = make_finding('package', agent, slug, pkg.get('version'), info, days,
                             {'package_name': pkg.get('name', ''),
                              'package_vendor': pkg.get('vendor') or ''})
            key = finding_key(f)
            if key in by_key:
                names = by_key[key]['eol']['package_name'].split(',')
                if pkg.get('name') not in names:
                    by_key[key]['eol']['package_name'] += ',' + pkg.get('name')
            else:
                by_key[key] = f
        if os_finding:
            os_finding['eol']['suppressed_packages'] = str(len(by_key))
        else:
            findings.extend(by_key.values())
    return findings


def finding_key(f):
    e = f['eol']
    return f"{e['agent_id']}|{e['type']}|{e['product']}|{e['cycle']}"


def fingerprint(f):
    e = f['eol']
    return f"{e['version']}|{e['cycle']}|{e['eol_date']}"   # NOT days: it grows daily


def apply_state(findings, state, baseline):
    new_state, now = {}, today().isoformat()
    for f in findings:
        key, fp = finding_key(f), fingerprint(f)
        prev = state.get(key)
        if baseline:
            status = 'baseline'
        elif prev is None:
            status = 'new'
        elif prev.get('fingerprint') != fp:
            status = 'changed'
        else:
            status = 'known'
        f['eol']['status'] = status
        f['eol']['first_seen'] = (prev or {}).get('first_seen', now)
        new_state[key] = {'fingerprint': fp, 'first_seen': f['eol']['first_seen']}
    return new_state


def send(findings):
    """One event per finding to analysisd, as the manager's own JSON log."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.connect(QUEUE)
    try:
        for f in findings:
            sock.send(('1:ens-eol:' + json.dumps(f, ensure_ascii=False)).encode())
    finally:
        sock.close()


def main():
    ap = argparse.ArgumentParser(description='End-of-life software detector for Wazuh (ENS op.exp.4)')
    ap.add_argument('--baseline', action='store_true',
                    help='mark every current finding as already known (no escalation)')
    ap.add_argument('--dry-run', action='store_true', help='print findings; send and write nothing')
    ap.add_argument('--agent', help='check only this agent id')
    args = ap.parse_args()

    conf = load_conf(CONF_FILE)
    with open(MAPPINGS_FILE) as fh:
        maps = json.load(fh)
    os.makedirs(DATA_DIR, exist_ok=True)

    catalog = EolCatalog()
    findings = collect(WazuhApi(conf), catalog, maps, args.agent)
    catalog.save()

    try:
        with open(STATE_FILE) as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    if args.agent:   # keep the other agents' state untouched
        new_state = {k: v for k, v in state.items() if not k.startswith(f'{args.agent}|')}
        new_state.update(apply_state(findings, state, args.baseline))
    else:
        new_state = apply_state(findings, state, args.baseline)

    counts = {}
    for f in findings:
        counts[f['eol']['status']] = counts.get(f['eol']['status'], 0) + 1
    log(f'findings: {len(findings)} {counts}')

    if args.dry_run:
        for f in findings:
            e = f['eol']
            print(f"{e['type']:8} {e['agent_name'][:22]:22} {e['product']:16} {e['cycle']:10} "
                  f"{e['days_past_eol']:>5} days  {e['risk']:11} [{e['status']}]")
        return 0

    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    for f in findings:
        f['eol']['scan_time'] = stamp
    # One summary per run (rule 100376): "last scan" for dashboards, and the
    # proof that the detector is alive.
    summary = {'integration': 'ens-eol', 'eol': {
        'type': 'scan_summary', 'scan_time': stamp, 'findings': str(len(findings)),
        **{f'count_{k}': str(v) for k, v in counts.items()}}}
    send(findings + [summary])
    with open(FINDINGS_LOG, 'a') as fh:
        for f in findings:
            fh.write(json.dumps(f, ensure_ascii=False) + '\n')
    chown_wazuh(FINDINGS_LOG)
    tmp = STATE_FILE + '.tmp'
    with open(tmp, 'w') as fh:
        json.dump(new_state, fh, indent=1)
    os.replace(tmp, STATE_FILE)
    chown_wazuh(STATE_FILE)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        log(f'FAILED: {exc}')
        try:   # rule 100377: a failed scan must not look like "no findings"
            if '--dry-run' in sys.argv:
                raise OSError
            send([{'integration': 'ens-eol',
                   'eol': {'type': 'scan_error', 'error': str(exc)[:500]}}])
        except OSError:
            pass
        sys.exit(1)
