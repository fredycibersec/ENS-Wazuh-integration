#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module software-changes: FLUSHER (cron, every 5 minutes).
#
# Reads the spool written by custom-ens-software.py and decides which raw
# events are a real software change. Every decision is sent back to Wazuh as
# one JSON event ({"integration": "ens-software", "ens_sw": {...}}) through
# the analysisd queue socket, the same way Wazuh's own wodles do. Rules
# 100360-100364 turn them into alerts, so they show up in any dashboard and
# reach whatever notification channel the installation already uses.
# Optionally it also sends an HTML email (see ens_software.conf).
#
# An event is only decided once it is GRACE seconds old, so the sibling
# events of the same operation have arrived.
#
# Windows (syscollector inventory):
#   * PAIR CANCELLATION: an add and a remove of the same program on the same
#     host within PAIR_WINDOW seconds is an update -> dropped. Generic, no
#     lists of program names.
#   * BURSTS: >= BURST_MIN events of the same kind on one host in one run
#     (first inventory of a new agent, re-scan, batch of Store updates that
#     did not pair) -> one 'burst' event (level 3), not one alert per program.
#   * Anything else -> one alert per program.
#
# Linux (apt/dpkg, yum):
#   * Updates never get here (dpkg logs them as 'upgrade', which the native
#     decoder does not decode; yum 'Updated' is ignored by the rules).
#   * TRANSACTIONS: events of one host closer than TXN_GAP seconds are one
#     change ('apt install X' pulls N dependencies -> 1 alert, not N), with
#     the apt command and the user who ran it.
#   * A transaction with only the apt command and no package = no-op/update
#     -> dropped. Packages WITHOUT an apt command (dpkg -i, scripts, vendor
#     installers) are reported and flagged: that is what is worth watching.
#
# Usage:  ens_software_flush.py [--dry-run] [--config FILE]
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

import configparser
import fcntl
import html
import json
import os
import smtplib
import socket
import sys
import time
from datetime import datetime
from email.mime.text import MIMEText

WAZUH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
CONFIG = f'{WAZUH}/etc/ens_software.conf'
LOG_FILE = f'{WAZUH}/logs/integrations.log'
QUEUE = f'{WAZUH}/queue/sockets/queue'

DEFAULTS = {
    'spool': f'{WAZUH}/logs/ens_software_spool.jsonl',
    'grace_seconds': '150',
    'pair_window_seconds': '30',
    'burst_min': '12',
    'txn_gap_seconds': '180',
    'max_packages_listed': '40',
    # optional HTML email
    'email_enabled': 'no',
    'smtp_server': 'localhost',
    'smtp_port': '25',
    'smtp_starttls': 'no',
    'smtp_user': '',
    'smtp_password': '',
    'email_from': '',
    'email_to': '',
}


def load_config(path):
    cp = configparser.ConfigParser()
    cp.read_dict({'flusher': DEFAULTS})
    if os.path.exists(path):
        cp.read(path)
    return cp['flusher']


CFG = load_config(sys.argv[sys.argv.index('--config') + 1] if '--config' in sys.argv else CONFIG)
SPOOL = os.environ.get('ENS_SOFTWARE_SPOOL', CFG['spool'])
LOCK = SPOOL + '.lock'
GRACE = int(os.environ.get('ENS_SOFTWARE_GRACE', CFG['grace_seconds']))
PAIR_WINDOW = int(CFG['pair_window_seconds'])
BURST_MIN = int(CFG['burst_min'])
TXN_GAP = int(CFG['txn_gap_seconds'])
MAX_LISTED = int(CFG['max_packages_listed'])


def log(msg):
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(f'ens-software-flush: {msg}\n')
    except OSError:
        pass


def parse_ts(s):
    for fmt in ('%Y-%m-%dT%H:%M:%S.%f%z', '%Y-%m-%dT%H:%M:%S%z'):
        try:
            return datetime.strptime(s, fmt).timestamp()
        except (ValueError, TypeError):
            pass
    return None


# ------------------------------------------------------------------ decisions

def is_update(r, win):
    opp = 'DELETED' if r['op'] == 'INSERTED' else 'INSERTED'
    return any(o is not r and o['op'] == opp and o['agent'] == r['agent']
               and o['name'] == r['name'] and o['_t'] and r['_t']
               and abs(o['_t'] - r['_t']) <= PAIR_WINDOW for o in win)


def partition_bursts(real):
    by_key = {}
    for r in real:
        by_key.setdefault((r['agent'], r['op']), []).append(r)
    bursts = {k: v for k, v in by_key.items() if len(v) >= BURST_MIN}
    singles = [r for r in real if (r['agent'], r['op']) not in bursts]
    return bursts, singles


def cluster_linux(recs):
    by_agent, clusters = {}, []
    for r in recs:
        if r['_t']:
            by_agent.setdefault(r['agent'], []).append(r)
    for rs in by_agent.values():
        rs.sort(key=lambda x: x['_t'])
        cur = [rs[0]]
        for r in rs[1:]:
            if r['_t'] - cur[-1]['_t'] <= TXN_GAP:
                cur.append(r)
            else:
                clusters.append(cur)
                cur = [r]
        clusters.append(cur)
    return clusters


def split_cluster(cluster):
    """One cluster (same host, events close in time) -> list of changes:
    one per apt command, with the packages apt itself listed for it
    ("Install:/Remove:" lines of history.log), plus one change with the
    packages no apt command listed = installed OUTSIDE apt (dpkg -i,
    scripts, vendor installers). Matching is by package name + operation, not by time,
    so a dpkg -i right after an apt run is not hidden inside it."""
    agent, agent_id = cluster[0]['agent'], cluster[0].get('agent_id', '')

    def new(cmd=''):
        return {'agent': agent, 'agent_id': agent_id, 'cmd': cmd, 'user': '',
                'listed': set(), 'installed': [], 'removed': [], 'recs': []}

    apt, outside = [], new()
    for r in cluster:                       # cluster is sorted by time
        if r['kind'] == 'cmd':
            apt.append(new(r['cmd']))
            apt[-1]['recs'].append(r)
        elif r['kind'] in ('user', 'aptpkgs'):
            target = apt[-1] if apt else outside   # both follow their Commandline
            target['recs'].append(r)
            if r['kind'] == 'user':
                target['user'] = r.get('user', '')
            else:
                target['listed'].update((n, r['op']) for n in r.get('names', []))
    have_lists = any(t['listed'] for t in apt)
    for r in (r for r in cluster if r['kind'] == 'pkg'):
        owner = next((t for t in apt if (r.get('name'), r['op']) in t['listed']), None)
        if owner is None and apt and not have_lists:
            # no "Install:" lines (older spool, or rpm/yum): fall back to the
            # last apt command before the package
            owner = [t for t in apt if t['recs'][0]['_t'] <= r['_t']][-1:] or apt[:1]
            owner = owner[0]
        target = owner or outside
        (target['removed'] if r['op'] == 'DELETED' else target['installed']).append(r)
        target['recs'].append(r)
    return apt + [outside]


def decide(recs, now):
    """-> (windows singles, windows bursts, linux transactions, pending, stats)"""
    win = [r for r in recs if r['kind'] == 'win']
    lin = [r for r in recs if r['kind'] in ('cmd', 'user', 'pkg', 'aptpkgs')]

    def settled(r):
        return bool(r['_t']) and now - r['_t'] >= GRACE

    settled_win = [r for r in win if settled(r)]
    pending = [r for r in win if not settled(r)]
    real = [r for r in settled_win if not is_update(r, win)]
    bursts, singles = partition_bursts(real)

    txns, noop = [], 0
    for cl in cluster_linux(lin):
        if max(r['_t'] for r in cl) > now - GRACE:
            pending.extend(cl)            # transaction still open
            continue
        for t in split_cluster(cl):
            if t['installed'] or t['removed']:
                txns.append(t)
            elif t['cmd']:
                noop += 1                 # apt command that changed no package
    stats = {'win_settled': len(settled_win), 'win_updates': len(settled_win) - len(real),
             'win_burst': sum(len(v) for v in bursts.values()), 'win_changes': len(singles),
             'linux_changes': len(txns), 'linux_noop': noop}
    return singles, bursts, txns, pending, stats


# ------------------------------------------------------------- event builders

def ev_windows(r):
    return {'event': 'windows_install' if r['op'] == 'INSERTED' else 'windows_uninstall',
            'agent': r['agent'], 'agent_id': r.get('agent_id', ''),
            'name': r.get('name', ''), 'version': r.get('version', ''),
            'vendor': r.get('vendor', ''), 'location': r.get('location', ''),
            'architecture': r.get('architecture', ''), 'install_time': r.get('install_time', ''),
            'first_seen': r.get('ts', '')}


def _pkg_list(pkgs):
    names = [f"{p['name']} {p.get('version', '')}".strip() for p in pkgs]
    more = len(names) - MAX_LISTED
    return ', '.join(names[:MAX_LISTED]) + (f' (+{more} more)' if more > 0 else '')


def ev_linux(t):
    inst, rem = t['installed'], t['removed']
    main = (inst or rem)[0]['name']
    extra = len(inst) + len(rem) - 1
    verb = ('installed' if inst and not rem else 'removed' if rem and not inst
            else 'installed/removed')
    summary = f"{main}{f' (+{extra} more)' if extra else ''} {verb}"
    if t['user']:
        summary += f" by {t['user']}"
    if not t['cmd']:
        summary += ' WITHOUT apt (dpkg -i, script or installer?)'
    return {'event': 'linux_change', 'agent': t['agent'], 'agent_id': t['agent_id'],
            'summary': summary, 'user': t['user'], 'command': t['cmd'],
            'no_apt_command': 'no' if t['cmd'] else 'yes',
            'installed_count': str(len(inst)), 'removed_count': str(len(rem)),
            'installed': _pkg_list(inst), 'removed': _pkg_list(rem),
            'first_seen': t['recs'][0].get('ts', '')}


def ev_burst(agent, op, rs):
    return {'event': 'burst', 'agent': agent, 'agent_id': rs[0].get('agent_id', ''),
            'operation': 'install' if op == 'INSERTED' else 'uninstall',
            'count': str(len(rs)), 'programs': _pkg_list(rs),
            'first_seen': min(r.get('ts', '') for r in rs)}


# --------------------------------------------------------------------- output

def send_to_wazuh(ev):
    # Values are strings on purpose: Wazuh's JSON decoder indexes everything as text.
    msg = '1:ens-software:' + json.dumps({'integration': 'ens-software', 'ens_sw': ev},
                                          ensure_ascii=False)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        s.connect(QUEUE)
        s.send(msg.encode('utf-8')[:65000])
    finally:
        s.close()


def email_html(ev):
    e = html.escape
    if ev['event'] == 'linux_change':
        title, rows = f"Software change on {ev['agent']}", [
            ('User', ev['user'] or '-'), ('Command', ev['command'] or 'none (dpkg -i, script or installer?)'),
            ('Installed', ev['installed'] or '-'), ('Removed', ev['removed'] or '-')]
    else:
        verb = 'installed on' if ev['event'] == 'windows_install' else 'removed from'
        title, rows = f"{ev['name']} {verb} {ev['agent']}", [
            ('Program', ev['name']), ('Version', ev['version'] or '-'), ('Vendor', ev['vendor'] or '-'),
            ('Path', ev['location'] or '-'), ('Install date', ev['install_time'] or '-')]
    trs = ''.join(f'<tr><td style="padding:6px 12px 6px 0;color:#555;vertical-align:top">{e(k)}</td>'
                  f'<td style="padding:6px 0;font-weight:600;word-break:break-all">{e(v)}</td></tr>'
                  for k, v in rows)
    return (f'<html><body style="font-family:Arial,sans-serif;color:#1E293B">'
            f'<h2 style="margin:0 0 12px">{e(title)}</h2><table>{trs}</table>'
            f'<p style="color:#555;font-size:12px;margin-top:16px">Check that this change was '
            f'authorised. ENS op.exp.1 / op.exp.2 / op.exp.5 &middot; Wazuh ENS integration.</p>'
            f'</body></html>'), title


def send_email(ev):
    body, title = email_html(ev)
    to = [a.strip() for a in CFG['email_to'].split(',') if a.strip()]
    msg = MIMEText(body, 'html', 'utf-8')
    msg['Subject'], msg['From'], msg['To'] = f'[Wazuh ENS] {title}', CFG['email_from'], ', '.join(to)
    with smtplib.SMTP(CFG['smtp_server'], int(CFG['smtp_port']), timeout=30) as s:
        if CFG.getboolean('smtp_starttls'):
            s.starttls()
        if CFG['smtp_user']:
            s.login(CFG['smtp_user'], CFG['smtp_password'])
        s.sendmail(CFG['email_from'], to, msg.as_string())


def emit(ev):
    send_to_wazuh(ev)
    if CFG.getboolean('email_enabled') and ev['event'] != 'burst':
        try:
            send_email(ev)
        except Exception as e:  # the Wazuh event is already out: log, do not retry
            log(f"ERROR email {ev.get('agent')}: {e}")


# ------------------------------------------------------------------------ I/O

def load(path):
    recs = []
    with open(path, encoding='utf-8') as f:
        for line in f:
            try:
                r = json.loads(line)
            except ValueError:
                continue
            r['_t'] = parse_ts(r.get('ts', ''))
            r.setdefault('kind', 'win')
            recs.append(r)
    return recs


def keep_writable(path):
    """The flusher runs as root; integratord appends to the spool as 'wazuh'.
    A spool (re)created by root would make every later append fail (EACCES)."""
    try:
        import pwd
        import grp
        os.chown(path, pwd.getpwnam('wazuh').pw_uid, grp.getgrnam('wazuh').gr_gid)
        os.chmod(path, 0o660)
    except (KeyError, PermissionError):
        pass


def strip(r):
    return {k: v for k, v in r.items() if not k.startswith('_')}


def plan(recs, now):
    singles, bursts, txns, pending, stats = decide(recs, now)
    events = ([(ev_windows(r), [r]) for r in singles]
              + [(ev_burst(a, op, rs), rs) for (a, op), rs in bursts.items()]
              + [(ev_linux(t), t['recs']) for t in txns])
    return events, pending, stats


def run_dry():
    if not os.path.exists(SPOOL):
        print('(empty spool)')
        return
    events, pending, stats = plan(load(SPOOL), time.time())
    for ev, _ in events:
        print('EVENT', json.dumps(ev, ensure_ascii=False))
    print(f'--- {stats} pending={len(pending)}')


def run():
    if not os.path.exists(SPOOL):
        return
    with open(LOCK, 'w') as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        work = SPOOL + '.processing'
        if not os.path.exists(work):          # leftover from a crashed run is reused
            try:
                os.rename(SPOOL, work)
            except FileNotFoundError:
                return
        events, pending, stats = plan(load(work), time.time())
        sent = 0
        for ev, recs in events:
            try:
                emit(ev)
                sent += 1
            except OSError as e:              # queue socket down (manager restarting)
                log(f'ERROR queue: {e}')
                pending.extend(recs)          # retry next run
        if pending:
            # APPEND: the integration may have created a new spool since the rename
            with open(SPOOL, 'a', encoding='utf-8') as f:
                for r in pending:
                    f.write(json.dumps(strip(r), ensure_ascii=False) + '\n')
            keep_writable(SPOOL)
        os.remove(work)
        if any(stats.values()):
            log(f'{stats} events_sent={sent} pending={len(pending)}')


if __name__ == '__main__':
    run_dry() if '--dry-run' in sys.argv else run()
