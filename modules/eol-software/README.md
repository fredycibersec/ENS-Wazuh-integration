# Module: eol-software (ENS op.exp.4)

Detects **end-of-life operating systems and software** on every agent, once a day. It crosses
the syscollector inventory (Wazuh API) with [endoflife.date](https://endoflife.date).

| ENS | Why |
|---|---|
| op.exp.4 Mantenimiento y actualizaciones de seguridad | software without vendor support gets no security fixes |

ISO/IEC 27001:2022: 8.8 (management of technical vulnerabilities).

Based on the Wazuh blog article
[Monitoring end-of-life software with Wazuh](https://wazuh.com/blog/monitoring-end-of-life-software-with-wazuh/),
with these changes:

- **Alerts once, not every night.** A state file gives each finding `eol.status` = `new`, `changed`, `known`
  or `baseline`. Only `new`/`changed` findings are escalated; known ones are kept at level 3 so the index
  always has the full daily picture. The original re-emits everything on every run, which means one email
  per finding per night with the default `email_alert_level`.
- **Windows and Windows Server.** The API returns no `platform` for Windows, and endoflife.date cycles look
  like `10-22h2` / `11-23h2-w` / `11-23h2-e`, where Home/Pro and Enterprise end on different dates.
- **Three-part cycles.** OpenSSL 1.1.0 and 1.1.1 are different branches; the original never matched them.
- **If the OS is already EOL, its packages are not listed one by one.** They are counted in
  `eol.suppressed_packages`: the fix is the same, migrate the host.
- **`eol.risk`** keyword band (`1-critical` … `4-recent`). The JSON decoder indexes every field as a
  string, so `days_past_eol` cannot be sorted or aggregated in a dashboard.
- **Disk cache of endoflife.date** (24 h). A stale copy is used if the site is unreachable.
- **No `<localfile>` and no `ossec.conf` change.** Events go straight to analysisd.
- **Least-privilege API user** (`agent:read` + `syscollector:read`), created and verified by
  `tools/create_api_user.sh`.
- **A failed scan raises an alert** (100377): no data must not look like no findings.

| Rule | Level | Meaning |
|---|---|---|
| 100375 | 12 | End-of-life **operating system** (new/changed) |
| 100374 | 12 | Software out of support for **1000+ days** (new/changed) |
| 100373 | 10 | Software out of support for 100–999 days (new/changed) |
| 100372 | 7 | Software out of support for less than 100 days (new/changed) |
| 100371 | 3 | Already reported, still present (daily) |
| 100376 | 3 | Scan finished (summary: last run, number of findings) |
| 100377 | 10 | Scan FAILED |

The level-12 rules exclude `known`/`baseline` **inside** the rule (`negate`). Wazuh keeps the
highest-level matching sibling, not the first one in the file. A separate low-level "known" rule on its
own would never win.

## Install

```bash
sudo bash install.sh
# Read-only API user (asks once for an API administrator), fills /var/ossec/etc/ens_eol.conf
sudo bash /var/ossec/integrations/ens_eol_create_api_user.sh
# First run: look, then record today's state as baseline (no flood of alerts on day one)
P=/var/ossec/framework/python/bin/python3; D=/var/ossec/integrations/ens_eol_detector.py
$P $D --dry-run
$P $D --baseline
```

Cron: `/etc/cron.d/ens-eol-detector`, daily at 01:30. Errors are logged to `logs/ens_eol/detector.log`.
The manager needs outbound HTTPS to `endoflife.date`; `install.sh` checks it.

Product and OS mappings live in `/var/ossec/etc/ens_eol_mappings.json`
(package name → endoflife.date slug; OS name prefix → slug; Windows build tables).
Check a slug before adding it: `https://endoflife.date/api/<slug>.json` must return 200.

Evidence of each run: `logs/ens_eol/findings.jsonl`. State: `logs/ens_eol/state.json`.

## Tested

- Clean managers 4.7.5, 4.9.2 and 4.14.11:
  - API user created and verified (read agents 200, delete agents 403), idempotent re-run;
  - real scans: 100372, 100373, 100375 and 100376;
  - second run: everything moves to 100371;
  - a scan against a dead API raises 100377;
  - install, uninstall and re-install.
- OS resolution checked against a real inventory of about 40 agents: Debian 9/11/12/13, Ubuntu 20.04/24.04,
  Windows 10/11 Home/Pro, Windows Server 2019/2022.
