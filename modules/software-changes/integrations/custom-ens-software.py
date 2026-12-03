#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# ENS module software-changes: SPOOLER integration (integratord).
# Attached in ossec.conf to the rule group 'ens_software_spool'.
#
# It does NOT notify. It appends one JSON line per raw software event to a
# spool; ens_software_flush.py (cron) decides later what is a real change.
#
# Events are classified by RULE GROUP, not by rule id, so renumbering the
# rules does not break it:
#   software_installed/software_removed + data.program   -> kind 'win'
#   apt_command                                          -> kind 'cmd'
#   apt_user                                             -> kind 'user'
#   dpkg_pkg / rpm_pkg                                   -> kind 'pkg'
#
# https://github.com/fredycibersec/ENS-Wazuh-integration

import json
import os
import re
import sys

WAZUH = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
SPOOL = os.environ.get('ENS_SOFTWARE_SPOOL', f'{WAZUH}/logs/ens_software_spool.jsonl')
LOG_FILE = f'{WAZUH}/logs/integrations.log'

APT_REMOVE = re.compile(r'(?i)\b(remove|purge|autoremove)\b')
APT_PKG_NAME = re.compile(r'(?:^|\),\s*)([^\s:,()]+):')
# dpkg.log: "<date> <time> install pkg:arch <old> <new>" / "... remove pkg:arch <ver> <none>"
DPKG_LINE = re.compile(r'^\S+ \S+ (\w+) (\S+?)(?::\S+)? (\S+) (\S+)')
# yum.log: "<date> Installed: name-ver.arch" / "... Erased: name"
YUM_LINE = re.compile(r'(Installed|Erased): (\S+)')


def log(msg):
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(f'custom-ens-software: {msg}\n')
    except OSError:
        pass


def build_record(alert):
    data = alert.get('data', {}) or {}
    rule = alert.get('rule', {}) or {}
    groups = set(rule.get('groups', []))
    full_log = alert.get('full_log', '') or ''
    rec = {
        'ts': alert.get('timestamp', ''),
        'agent': (alert.get('agent', {}) or {}).get('name') or 'unknown',
        'agent_id': (alert.get('agent', {}) or {}).get('id', ''),
        'alert_id': alert.get('id', ''),
        'rule': str(rule.get('id', '')),
    }

    if 'apt_command' in groups:
        cmd = data.get('apt_commandline', '')
        rec.update(kind='cmd', cmd=cmd,
                   op='DELETED' if APT_REMOVE.search(cmd) else 'INSERTED')
        return rec

    if 'apt_packages' in groups:
        # "cowsay:amd64 (3.03-8), perl:amd64 (5.36.0-7, automatic)" -> names
        names = APT_PKG_NAME.findall(data.get('apt_packages', ''))
        rec.update(kind='aptpkgs', names=names,
                   op='DELETED' if data.get('apt_action') in ('Remove', 'Purge') else 'INSERTED')
        return rec

    if 'apt_user' in groups:
        rec.update(kind='user', user=data.get('apt_user', ''), uid=data.get('apt_uid', ''))
        return rec

    if 'dpkg_pkg' in groups:
        status = (data.get('dpkg_status') or '').lower()
        m = DPKG_LINE.match(full_log)
        name, version = data.get('package', ''), ''
        if m:
            name = name or m.group(2)
            # install: the native decoder keeps the OLD version ('<none>');
            # the new one is the last field. remove: the third field.
            version = m.group(4) if status == 'install' else m.group(3)
        if version == '<none>':
            version = ''
        rec.update(kind='pkg', op='DELETED' if status == 'remove' else 'INSERTED',
                   name=name, version=version, architecture=data.get('arch', ''))
        return rec

    if 'rpm_pkg' in groups:
        m = YUM_LINE.search(full_log)
        rec.update(kind='pkg',
                   op='DELETED' if (m and m.group(1) == 'Erased') else 'INSERTED',
                   name=m.group(2) if m else full_log[-120:], version='')
        return rec

    prog = data.get('program', {}) or {}
    rec.update(kind='win',
               op=(data.get('operation_type') or '').upper(),
               name=prog.get('name', ''),
               version=prog.get('version', ''),
               vendor=(prog.get('vendor') or '').strip(),
               location=(prog.get('location') or '').strip(),
               architecture=prog.get('architecture', ''),
               install_time=(prog.get('install_time') or '').strip())
    return rec


def main():
    if len(sys.argv) < 2:
        log('ERROR: no alert file argument')
        sys.exit(1)
    try:
        with open(sys.argv[1]) as f:
            alert = json.load(f)
        line = (json.dumps(build_record(alert), ensure_ascii=False) + '\n').encode('utf-8')
        # One short line with O_APPEND is atomic (< PIPE_BUF): safe against the
        # flusher and against concurrent integratord workers.
        fd = os.open(SPOOL, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o660)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    except Exception as e:  # never break integratord
        log(f'ERROR: {e}')
        sys.exit(1)


if __name__ == '__main__':
    main()
