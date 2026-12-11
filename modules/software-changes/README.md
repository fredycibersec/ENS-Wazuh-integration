# Module: software-changes (ENS op.exp.1 / op.exp.2 / op.exp.5)

Alerts when software is **installed or removed** on Windows and Linux agents:
one alert per real change, with host, product, version and (on Debian/Ubuntu)
the user and the apt command. **Updates are not alerted.**

| ENS | Why |
|---|---|
| op.exp.1 Inventario de activos | keeps the software inventory under watch, change by change |
| op.exp.2 Configuración de seguridad | unauthorised software breaks the approved baseline |
| op.exp.5 Gestión de cambios | every install/uninstall is a change that should be authorised |

ISO/IEC 27001:2022: 5.9 (inventory), 8.19 (installation of software on operational systems), 8.32 (change management).

## Why it is not just a rule

Syscollector reports an **update** as an uninstall of the old version plus an install of the new one.
A rule alerting on every inventory delta therefore fires twice on every browser update, and hundreds of
times on the first inventory of a new agent. The Wazuh rule engine is stateless: it cannot "wait and see"
or take back an alert it has already raised.

So the module works in two layers:

1. **Raw events** (level 3, never emailed) go to a spool through an integration (`custom-ens-software`):
   - Windows syscollector deltas (children of the stock rule 221).
   - apt `history.log`.
   - `dpkg.log`.
   - `yum.log`.
2. **A flusher** (`ens_software_flush.py`, every 5 minutes) waits a grace period, then:
   - cancels uninstall+install pairs of the same program (updates);
   - groups each apt transaction with its command and user;
   - flags packages that did **not** come through apt (`dpkg -i`, scripts, vendor installers);
   - sets aside bursts (first inventory, re-scans) as a single low-level event;
   - sends one consolidated event per real change back to analysisd.

| Rule | Level | Meaning |
|---|---|---|
| 100361 | 10 | Windows: software INSTALLED |
| 100362 | 10 | Windows: software REMOVED |
| 100363 | 10 | Linux: packages installed/removed (summary, user, command, or "installed WITHOUT apt") |
| 100364 | 3 | Burst set aside (e.g. first inventory of a new agent) |
| 100350–100359, 100365 | 0/3 | Raw events (evidence in the index) |
| 100358 / 100359 | 3 | Kernel package installed/removed: recorded, not spooled |

Level 10 is below Wazuh's default `email_alert_level` (12). Raise 100361–100363 to 12 if you want Wazuh's
own email, or enable the HTML email of the flusher in `/var/ossec/etc/ens_software.conf`.

## Install

```bash
sudo bash install.sh            # --dry-run first if you like
# Linux agents: assign them to the group with the package-manager logs
/var/ossec/bin/agent_groups -a -i <AGENT_ID> -g ens-software -q   # never -f (it replaces all groups)
```

Windows agents need nothing: syscollector's package inventory is on by default.

What `install.sh` changes:
- rules + decoders in `etc/rules` / `etc/decoders`;
- integration and flusher in `integrations/`;
- one `<integration>` block between markers in `ossec.conf`;
- agent group `ens-software` (`agent.conf` with apt `history.log` and `yum.log`);
- spool `logs/ens_software_spool.jsonl` (`wazuh:wazuh 660`);
- `/etc/cron.d/ens-software-flush`.

```bash
# What would the flusher report right now?
/var/ossec/framework/python/bin/python3 /var/ossec/integrations/ens_software_flush.py --dry-run
```

## Settings (`/var/ossec/etc/ens_software.conf`)

`grace` (150 s), `pair_window` (30 s), `burst_min` (12), `txn_gap` (180 s), `max_packages_listed` (40),
optional SMTP. Defaults are commented in the file.

## Notes and limits

- `/var/log/dpkg.log` is not added to the group: the Wazuh agent for Debian/Ubuntu already reads it.
  Listing it twice only logs warning 1958.
- The group uses `history.lo?` / `yum.lo?` wildcards on purpose. A pattern that matches nothing is skipped
  quietly, so the same group works on Debian and RHEL agents without "Could not open file" errors.
  Logcollector only treats `*` and `?` as wildcards, not `[..]`.
- **dnf** (RHEL 8+) and snap/pip/npm are not covered yet.
- Windows has no user attribution: syscollector does not record who installed a program.
- Portable executables that are never "installed" are out of scope (Sysmon EID 1 would be needed).

## Tested

Clean managers 4.7.5, 4.9.2 and 4.14.11 (install, `analysisd -t`, logtest, uninstall, re-install).
On 4.14.11, with a Debian 12 agent:
- `apt install` / `apt remove`: one alert each, with the command;
- `dpkg -i`: flagged "installed WITHOUT apt";
- kernel packages: recorded only;
- real Windows syscollector events replayed through stock rule 221:
  - a Chrome update pair: cancelled;
  - a single install or uninstall: 100361 / 100362;
  - 13 programs at once: 100364.
