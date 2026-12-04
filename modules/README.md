# Optional operational modules

Self-contained add-ons that cover ENS controls the SCA policies and the base
detection rules cannot: things that need **state** (what changed since
yesterday?), an **external source** (is this version still supported?) or the
**SIEM's own configuration** (who can log in to Wazuh, and with which password?).

Each module is independent: install only the ones you want, in any order.

| Module | ENS | ISO 27001:2022 | Rule IDs | What it gives you |
|---|---|---|---|---|
| [`software-changes`](software-changes/) | op.exp.1, op.exp.2, op.exp.5 | 5.9, 8.19, 8.32 | 100350–100365 | One alert per software **installed or removed** on Windows and Linux agents. Updates are not alerted, and neither is the first inventory of a new agent |
| [`eol-software`](eol-software/) | op.exp.4 | 8.8 | 100370–100377 | Daily detection of **end-of-life** operating systems and software (endoflife.date), alerting once per finding instead of every night |
| [`access-control`](access-control/) | op.acc.3, op.acc.4, op.acc.5, op.acc.6 | 5.15, 5.17, 5.18, 8.2, 8.5 | 100240–100243 | Weekly **default-password audit** of the indexer and the Wazuh API. A tested helper to create **read-only dashboard users** for auditors and management |

Common to all of them:

- **Wazuh manager 4.x** (tested on clean 4.7.5, 4.9.2 and 4.14.11 managers).
  `access-control/create_readonly_user.sh` needs the OpenSearch-based indexer, which means Wazuh 4.3 or later.
- **They do not depend on your own rules.** Each `install.sh` refuses to install if one of its rule IDs or
  decoder names is already in use (renumber the rules and keep the groups).
- `install.sh` makes a backup before touching `ossec.conf` (only `software-changes` touches it).
  It sets `root:wazuh` ownership and modes, and validates with `wazuh-analysisd -t`.
  It reads the output, because the exit code is 0 even when a rules file cannot be read.
  It rolls back on problems and asks before restarting the manager (`--yes`, `--no-restart`, `--dry-run`).
- **No email flood.** Raw events are level 3 and not emailed. Only a real change or finding is escalated.
  A whole weekly or daily run produces at most a handful of alerts at level 12 (the default `email_alert_level`).
- Scheduled jobs go in `/etc/cron.d/`. Docker-based managers have no cron, so the installer then prints
  the command to schedule from the host (`docker exec ...`).
- Results reach analysisd straight through its local socket, as JSON events. No extra `<localfile>` is
  needed for that, and nothing is written outside `/var/ossec` except the cron file.
- `uninstall.sh` in every module.
