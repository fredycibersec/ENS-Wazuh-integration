# Changelog

## [Unreleased]

### Changed — Wazuh review (rules, SCA check IDs, TLS)

Breaking changes; see "Upgrading" below. Every point was checked against the Wazuh 4.14.11
ruleset and source, and on a real `wazuh/wazuh-manager:4.14.11` (`tests/ruleset`, now in CI).

- **Detection rules no longer override Wazuh alerts.** The old rules were `<if_sid>` children
  with no condition, so they replaced their parent's alert, and most parents were wrong. On
  wazuh-manager 4.14.11 this, among others: relabelled every failed SSH password (5760) as
  "Weak SSH cipher" and stopped brute-force rule 5763; turned "non-existent user" (5710) into
  100203 and stopped 5712; reported `useradd` as "account deleted", `groupadd` as "user created"
  and `userdel` as "account modified"; turned every PAM session opened into "SSH authentication
  failure"; raised nightly log rotation (591) to level 12; dropped auditd "daemon end" from
  level 10 to 3 and made every audit record a level-3 alert. Now:
  - `rules/ens_rule_map.json` maps Wazuh's own rule IDs to ENS controls and ISO 27001 (parents as
    corrected in the review, e.g. 5716/5760/5503 auth failure, 5402/5401 sudo, 5902/5903/5904
    accounts, 513/521 malware, 5763/5720/5551/40112 brute force, 80703 auditd stop, 592 log
    truncated, 40601 scan, 5752/5753/5759 SSH crypto). Their alerts are untouched.
  - `rules/ens_detection_rules.xml` keeps only additive detections with their own condition and
    all of their parent's groups and MITRE IDs: **100233/100234** (new: user added to
    wheel/admin/root/docker/lxd via usermod/gpasswd; Wazuh only raises sudo), **100302**
    (critical file changed) and **100340** (log under `/var/log` truncated; 592 only, rotation
    no longer matches).
  - Removed: 100200–100203, 100210, 100220, 100221, 100230–100232, 100300, 100301, 100310,
    100320, 100321, 100330, 100331, 100400, 100401, 100500, 100600, 100601. Their mapping is in
    `rules/ens_rule_map.json`. 100600/100601 ("service started/stopped", on Wazuh's own 502/503)
    have no replacement: Wazuh has no rule for systemd service start/stop, only for failures;
    mp.s.2 is no longer covered by rules.
  - The summary dashboard finds ENS alerts by `rule.id` (generated with
    `tools/ens_rule_map.py --write`) instead of `rule.groups: ENS_*`; "Alerts by Control Family"
    is now "Alerts by Control", one bar per ENS control.
- **SCA check IDs renumbered** (same last three digits): `ens_linux` 30xxx → **90xxx**,
  `ens_windows` 31xxx → **91xxx**, `ens_windows_remote` 31xxx → **92xxx**. Wazuh skips a whole
  policy whose check IDs another loaded policy already uses: `ens_linux` overlapped with CIS
  Rocky Linux 8 (5 IDs), macOS 13 and HP-UX (23); `ens_windows` with CIS Amazon Linux 2023 (14);
  `ens_windows_remote` reused all 18 `ens_windows` IDs and `install.sh` loads both. On the
  wazuh-manager image (Amazon Linux 2023) both Windows policies were skipped. No ID in the new
  ranges is used by any policy bundled with Wazuh 4.14.11 or `main`. CI checks duplicates across
  files. Mapping tables above and in the docs use the new IDs.
- **TLS is verified.** `verify=False`, `curl -k` and the suppressed warnings are gone from the sync
  tool, `install_sync.sh`, `deploy_sca_agents.sh` and `tests/diagnose_sca.sh`:
  - Wazuh API: pinned to its own certificate (`https.cert` in `api.yaml`), because Wazuh's
    self-signed API certificate is never renewed and expires after a year; `WAZUH_CA` for a
    CA-signed one.
  - Indexer: Wazuh root CA (`/etc/wazuh-indexer/certs/root-ca.pem` or
    `/etc/filebeat/certs/root-ca.pem`) with hostname check. Default host from `filebeat.yml`,
    else `https://127.0.0.1:9200` — the certificate never lists `localhost`.
  - `--insecure` / `ENS_TLS_INSECURE=1` to skip verification explicitly. New sync tool flags
    `--show-tls` and `--check-connection`.
- Sync tool: deletes documents of checks that no longer exist for the agent/policy pairs it
  refreshed; stops logging the first characters of passwords. `install_sync.sh` masks passwords
  when it shows the tar lines it could not parse. `deploy_sca_agents.sh` passes the API password
  to curl on stdin instead of embedding it in Python source.

#### Upgrading
1. Copy the new `rules/ens_detection_rules.xml` and SCA policies (`sudo bash install.sh`, or by
   hand) and restart the manager. Agents get the renumbered policies through their groups
   (`sudo bash deploy_sca_agents.sh`).
2. Re-import `dashboards/ens_dashboard.ndjson` (overwrite).
3. Saved searches, alerts or reports on `rule.groups: ENS_*` / `ISO27001_*` or on rule IDs
   100200–100601 must use the Wazuh rule IDs in `rules/ens_rule_map.json`
   (`python3 tools/ens_rule_map.py --list`). Anything filtering on SCA check IDs 30xxx/31xxx
   must use 90xxx/91xxx/92xxx.
4. Re-run `sudo bash install_sync.sh`: it tests TLS before installing and rewrites the cron job
   without the old `OS_HOST=https://localhost:9200`.

### Changed
- **ENS control IDs, levels and ISO tags aligned with RD 311/2022 Anexo II** (#18). Several tags used
  RD 3/2010 numbering. Saved searches, alerts and reports that filter on the old values need updating:

  | Checks / rules | Old `ens` | New `ens` | Level | ISO 27001:2022 |
  |---|---|---|---|---|
  | 30010–30014, 31010, 31011 (passwords) | op.acc.2 | op.acc.6 (R1) | Básico | 5.15 → 5.17 |
  | 30020–30022, 31034 | op.acc.3 | op.acc.3 | Básico → Medio (n.a. at BAJO) | 5.3 |
  | 30040–30042 (SSH forwarding) | op.acc.7 (no longer exists) | op.acc.6 (R9 acceso remoto) | Medio → Básico | 6.7 → 8.20 |
  | 30123, 30130, 30131 | op.exp.10 (now "claves criptográficas") | op.exp.8 (R3/R4) | unchanged | 8.15 |
  | 30126, 31200 (time sync) | op.exp.8 | op.exp.8 (R2) | Básico → Medio | 8.15 → 8.17 |
  | 30201, 31031 (host firewall) | op.mon.1 | op.mon.1 | unchanged | 8.16 → 8.20 |
  | 30320 (SYN cookies) | mp.s.3 | mp.s.4 | Básico → Medio | 8.6 |
  | 30321–30325 (network sysctl) | mp.com.4 | op.exp.2 | Básico | 8.22 → 8.20 |
  | 30400, 31400 (session lock) | mp.eq.2 | mp.eq.2 | Básico → Medio (n.a. at BAJO) | 8.1 |
  | 30500 (disk encryption) | mp.info.3 (now "firma electrónica") | mp.si.2 | Medio | 8.24 |
  | 30510 (backup) | mp.info.9 (doesn't exist) | mp.info.6 | Básico | 8.13 |
  | 30600–30602 (telnet/rsh/ftp) | mp.s.2 | op.exp.2 (mínima funcionalidad) | Básico | 8.26 → 8.9 |
  | 30700, 31700 (updates) | mp.sw.2 | op.exp.4 | Básico | 8.29 → 8.8 |
  | rules 100331, 100340 | `ENS_op.exp.10` | `ENS_op.exp.8` | — | 8.15 |

  Docs: op.exp.5 is n.a. in category BÁSICA (now Medio). The manual-evidence tables use the
  RD 311/2022 IDs (mp.info.3 Firma electrónica, mp.info.4 Sellos de tiempo, mp.si.1 Marcado de
  soportes). The README explains categories (BÁSICA/MEDIA/ALTA) vs. levels (BAJO/MEDIO/ALTO).
  Check IDs are unchanged.

### Added
- **Optional operational modules** (`modules/`, each with `install.sh`/`uninstall.sh` and an English README; tested on clean Wazuh managers 4.7.5, 4.9.2 and 4.14.11):
  - `software-changes` (op.exp.1/op.exp.2/op.exp.5, rules 100350–100365): one alert per software installed or removed on Windows (syscollector, stock rule 221) and Debian/RHEL (apt `history.log`, `dpkg.log`, `yum.log`). A spooler integration plus a flusher cancel install/uninstall pairs (updates), group apt transactions with their user and command, flag packages installed outside apt (`dpkg -i`), and set aside bursts such as a new agent's first inventory.
  - `eol-software` (op.exp.4, rules 100370–100377): daily end-of-life detection of operating systems and software against endoflife.date, based on the Wazuh blog article. It adds Windows coverage, three-part cycles, a state file so each finding alerts once (`new`/`changed`) instead of every night, a least-privilege API user helper, and an alert when the scan fails.
  - `access-control` (op.acc.3–op.acc.6, rules 100240–100243): weekly audit of Wazuh's default passwords on the indexer and the Wazuh API (passwords are never logged), and a helper that creates read-only dashboard users across indexer role, `kibana_read_only` UI mode and Wazuh API `readonly` role mapping, verified end to end.
- `docs/controls_mapping.md`: "Optional operational modules" table (adds op.exp.1 and op.exp.4 coverage).
- Licensing: `LICENSE` now holds only the full, unmodified GPL-2.0 text, so GitHub detects the
  license (it only had the project notice before). The project notice (copyright holder, contact
  and the "version 2 or any later version" grant) moved to `COPYRIGHT`. Every script, policy and
  rule file has an `SPDX-License-Identifier: GPL-2.0-or-later` header. README states the license as
  GPL-2.0-or-later, and CONTRIBUTING has a Licensing section.
- `docs/iso27001_mapping.md`: compatibility note documenting that Wazuh's own native ISO 27001 module (`wazuh-dashboard-plugins#8286`) uses ISO/IEC 27001:2013 numbering internally, while this project uses 2022 — flagged so the two don't get confused if run side by side.
- `rules/ens_detection_rules.xml`: each `ISO27001_<control>` group is now paired with a lowercase `iso_27001_<control>` token, matching the naming convention Wazuh's own bundled ruleset uses for other frameworks (`pci_dss_11.4`, `gdpr_IV_35.7.d`, `tsc_CC6.1`, ...). Purely additive, low-cost hedge in case a future Wazuh dashboard release enriches compliance fields from that pattern — not confirmed to have any effect today.

### Fixed
- Removed 6 pre-existing panels from `ens_dashboard.ndjson` (`ens-viz-by-level`, `ens-viz-top-failing`, `ens-viz-sca-by-family`, `ens-viz-compliance-pct-bar`, `ens-viz-control-detail-table`, `ens-viz-agent-control-table`) that queried `data.sca.type: check` against `wazuh-alerts-*`. Wazuh only writes an individual check event there on the first scan or on a pass/fail state change — never a full snapshot — so these panels showed sparse, inconsistent data depending on the selected time range (regression from an earlier fix in this same history; see commit `6206583`). The main dashboard now only uses `data.sca.type: summary` and detection-rule alerts, both of which Wazuh indexes reliably.
- Per-control compliance detail (for both ENS and the new ISO 27001:2022 tagging) is now exclusively in `ens_sca_checks_dashboard.ndjson` (Phase 2), which is fed a full snapshot on every run by `tools/sync_sca_to_opensearch.py` and does not have the sparsity problem above.
- `tools/sync_sca_to_opensearch.py`: added `iso_27001` to the `ens-sca-checks` index mapping as `keyword`.
- `tests/validate_sca.py`: warns if a check is missing the `iso_27001` compliance tag.

### Added
- ENS ↔ ISO/IEC 27001:2022 controls mapping (`docs/iso27001_mapping.md`), covering both automated and manual-evidence ENS controls
- `iso_27001` compliance tag added to all 96 SCA checks (`ens_linux.yml`, `ens_windows.yml`, `ens_windows_remote.yml`), alongside the existing `ens`/`ens_nivel` tags
- `ISO27001_<control>` groups added to all 25 tagged detection rules in `ens_detection_rules.xml`, alongside the existing `ENS_<control>` groups
- `ens_sca_checks_dashboard.ndjson` (Phase 2 check-level dashboard): ENS and ISO 27001:2022 compliance % by control, per-control detail table, per-agent drill-down for both frameworks, and an ENS↔ISO 27001 crosswalk table validated against live check data
- Initial SCA policy for Linux (`ens_linux.yml`) with 40+ checks covering op.acc, op.exp, op.mon, mp.com, mp.eq, mp.info, mp.s, mp.sw
- Initial SCA policy for Windows (`ens_windows.yml`) with baseline checks
- Detection rules (`ens_detection_rules.xml`) mapping existing Wazuh events to ENS controls
- Automated installer and uninstaller scripts
- Full ENS ↔ Wazuh controls mapping reference (`docs/controls_mapping.md`)
- SCA policy validation script (`tests/validate_sca.py`)
- GitHub Actions CI workflow for syntax validation
- **20 new SCA checks** across Linux and Windows (see breakdown below)
- **Remote/agentless Windows mode** (`sca/ens_windows_remote.yml` + `tools/collect_registry.py`):
  - Workaround for Wazuh SCA engine regression in 4.14.x that rejects `r:HKLM\...` rules on Linux managers (tracked upstream at [wazuh/wazuh#28979](https://github.com/wazuh/wazuh/issues/28979))
  - Covers the same 9 ENS checks (IDs 31010–31700) using `f:` rules against a local registry snapshot
  - Collector script supports WinRM (primary) and SSH (fallback) with single-host and batch modes
  - Policy is skipped silently if no snapshot file is present — no false positives

#### Linux new checks (Básico unless noted)
- 30005/30006: `/etc/shadow` and `/etc/passwd` permissions — `op.acc.1`
- 30014: Password complexity via `pam_pwquality` (minlen, minclass) — `op.acc.2`
- 30022: Default `umask` ≥ 027 — `op.acc.3`
- 30042: SSH `AllowAgentForwarding no` — `op.acc.7` Medio
- 30106: `/tmp` mounted with `noexec,nosuid,nodev` — `op.exp.2`
- 30107: `kernel.yama.ptrace_scope` ≥ 1 — `op.exp.2`
- 30108: `kernel.dmesg_restrict = 1` — `op.exp.2` Medio
- 30126: NTP/Chrony/systemd-timesyncd active — `op.exp.8`
- 30323: Reverse path filtering (`rp_filter = 1`) — `mp.com.4`
- 30324: ICMP broadcast ignored — `mp.com.4`
- 30325: Martian packet logging — `mp.com.4`
- 30602: FTP server not installed — `mp.s.2`

#### Windows new checks (Básico unless noted) — native + remote mode
- 31032: NLA required for RDP — `op.acc.6`
- 31033: WDigest authentication disabled — `op.acc.6`
- 31034: UAC prompts for consent/credentials — `op.acc.3`
- 31102: SMBv1 protocol disabled — `op.exp.2`
- 31121: PowerShell Script Block Logging enabled — `op.exp.8`
- 31200: Windows Time service syncs from valid source — `op.exp.8`
- 31035: LSASS runs as Protected Process Light — `op.acc.6` Medio
- 31036: Virtualization Based Security enabled — `op.acc.6` Medio
- 31302: RDP uses High or FIPS encryption — `mp.com.2` Medio

### Fixed
- `ens_windows.yml` check 31010: replaced non-POSIX regex shorthands (`\d`, `{n,}`) with POSIX-compliant equivalents supported by Wazuh's OS_Regex engine
- `ens_linux.yml` checks 30010, 30013: same class of POSIX regex fix
