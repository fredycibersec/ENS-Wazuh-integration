# ENS Wazuh Integration

[![Wazuh](https://img.shields.io/badge/Wazuh-4.x-blue)](https://wazuh.com)
[![License](https://img.shields.io/badge/License-GPL--2.0--or--later-green)](LICENSE)
[![ENS](https://img.shields.io/badge/ENS-RD%20311%2F2022-red)](https://www.boe.es/boe/dias/2022/05/03/pdfs/BOE-A-2022-7191.pdf)

Community integration of the **Spanish National Security Framework (Esquema Nacional de Seguridad — ENS, Real Decreto 311/2022)** for [Wazuh](https://wazuh.com).

> [!NOTE]
> This is a community project maintained by a [Wazuh Ambassador](https://wazuh.com/community/ambassador-program/). It is not officially supported by Wazuh, Inc.

> [!IMPORTANT]
> **This branch is for Wazuh 4.x.** Wazuh 5.0 removed the XML ruleset, moved the manager to
> `/var/wazuh-manager` and indexes SCA results itself, so this version does not install on 5.x.
> Wazuh 5.x support is being developed in the
> [`wazuh-5.0`](https://github.com/fredycibersec/ENS-Wazuh-integration/tree/wazuh-5.0) branch
> (in progress, see [#5](https://github.com/fredycibersec/ENS-Wazuh-integration/pull/5)).
> The [`wazuh-4.x`](https://github.com/fredycibersec/ENS-Wazuh-integration/tree/wazuh-4.x)
> branch keeps the 4.x version.

---
<p align="center">
  <img width="900" alt="ENS Dashboard" src="https://github.com/user-attachments/assets/6a98315f-da6b-4e54-a4aa-c07e9fd6672b" />
  <img width="900" alt="SCA-ENS Dashboard" src="https://github.com/user-attachments/assets/6ea25533-2c2f-49e0-bac5-eda1cb3d2fad" />
</p>



## What is ENS?

The **Esquema Nacional de Seguridad (ENS)** is the Spanish national cybersecurity framework, mandatory for public administrations and their technology providers. It is defined in **Real Decreto 311/2022**. A system is classified in a **category** (BÁSICA, MEDIA or ALTA), and each security dimension in a
**level** (BAJO, MEDIO or ALTO). Anexo II says, per measure, from which category or level it applies.
This project tags every check with the lowest one at which its measure (or refuerzo) is required:

| Tag | Meaning |
|-------|-------------|
| **Básico** | Required from category BÁSICA / level BAJO |
| **Medio** | Required from category MEDIA / level MEDIO |
| **Alto** | Required only at category ALTA / level ALTO |

ENS covers three control families: **[org]** Organizational, **[op]** Operational, and **[mp]** Protection Measures.

---

## What this integration provides

| Component | Description |
|-----------|-------------|
| **SCA Policies** | YAML policies for Linux and Windows agents that audit system configuration against ENS controls |
| **Detection Rules** | ENS mapping of Wazuh's own rule IDs ([rules/ens_rule_map.json](rules/ens_rule_map.json)) plus a few additive ENS rules; Wazuh's alerts are never overridden ([details](#detection-rules-design)) |
| **Control Mapping** | Full reference table mapping ENS controls to Wazuh checks and rules |
| **ISO 27001 Mapping** | Every SCA check and detection rule is also tagged with its equivalent ISO/IEC 27001:2022 Annex A control ([docs/iso27001_mapping.md](docs/iso27001_mapping.md)) |
| **Dashboards** | OpenSearch dashboards for ENS compliance visualization |
| **API Sync Tool** | Bridge script that indexes check-level SCA data into a dedicated OpenSearch index for rich dashboards |

---

## Optional operational modules

Beyond SCA and the base rules, [`modules/`](modules/README.md) holds independent add-ons for controls that
need state, an external source or the SIEM's own configuration:
- **software-changes**: alert on software installed or removed, not on updates (op.exp.1/op.exp.5).
- **eol-software**: end-of-life OS and software detection (op.exp.4).
- **access-control**: default-password audit and read-only dashboard users (op.acc.3–op.acc.6).

## Supported versions

- **Wazuh**: 4.4 or later (4.7+ recommended). Not compatible with Wazuh 5.x: see the
  [`wazuh-5.0`](https://github.com/fredycibersec/ENS-Wazuh-integration/tree/wazuh-5.0) branch.
- **Agents**: Linux (RHEL/CentOS/Debian/Ubuntu/Kali), Windows 10/11/Server 2019+
- **OpenSearch**: 2.x (for dashboards)

---

## Installation overview

The integration has two phases:

| Phase | Script | What it does |
|-------|--------|--------------|
| **1 — Core** | `install.sh` | Installs SCA policies, detection rules, and configures the manager |
| **2 — Sync** | `install_sync.sh` | Installs the API bridge, cron job, and check-level dashboard |

---

## Phase 1 — Core installation

### Automated

```bash
git clone https://github.com/fredycibersec/ENS-Wazuh-integration.git
cd ENS-Wazuh-integration
sudo bash install.sh
```

The installer:
1. Copies SCA policies to `/var/ossec/ruleset/sca/`
2. Copies detection rules to `/var/ossec/etc/rules/`
3. Updates `ossec.conf` to enable the ENS SCA policies
4. Restarts the Wazuh manager

### Manual

#### 1. Copy SCA policies

```bash
sudo cp sca/ens_linux.yml /var/ossec/ruleset/sca/
sudo cp sca/ens_windows.yml /var/ossec/ruleset/sca/
```

#### 2. Enable SCA policies in ossec.conf

Add the following inside the `<sca>` block in `/var/ossec/etc/ossec.conf`:

```xml
<sca>
  <enabled>yes</enabled>
  <scan_on_start>yes</scan_on_start>
  <interval>12h</interval>
  <skip_nfs>yes</skip_nfs>
  <policies>
    <policy>ruleset/sca/ens_linux.yml</policy>
    <policy>ruleset/sca/ens_windows.yml</policy>
  </policies>
</sca>
```

#### 3. Copy detection rules

```bash
sudo cp rules/ens_detection_rules.xml /var/ossec/etc/rules/
```

#### 4. Import the summary dashboard

1. Open OpenSearch Dashboards (usually `https://<wazuh-ip>`)
2. Go to **Stack Management → Saved Objects → Import**
3. Upload `dashboards/ens_dashboard.ndjson`
4. Navigate to **Dashboards → ENS — Esquema Nacional de Seguridad**

> **Note:** The NDJSON uses the `wazuh-alerts-*` index pattern that Wazuh creates automatically. It only shows policy-level scores and detection-rule alerts — data Wazuh reliably indexes on its own. Per-control compliance detail (which specific ENS/ISO 27001 controls pass or fail, and on which agents) requires Phase 2 below, because Wazuh does not index a full snapshot of individual check results into `wazuh-alerts-*` (see the note in Phase 2).

#### 5. Restart Wazuh manager

```bash
sudo systemctl restart wazuh-manager
```

---

## Phase 2 — API Sync Tool (check-level dashboard)

Wazuh 4.x only indexes SCA **summary** events into `wazuh-alerts-*`. Individual check events (`data.sca.type: check`) are only written there on the first scan or when a check's result changes between scans — never a full snapshot — and are otherwise stored in SQLite on the manager, accessible only via the Wazuh REST API. A dashboard panel that queries `data.sca.check.*` in `wazuh-alerts-*` will therefore show sparse, inconsistent data that depends on the time range picked, not the real current state. The sync tool bridges this gap by polling the API and indexing a full, up-to-date check-level snapshot into a dedicated `ens-sca-checks` OpenSearch index on every run — this is the only reliable source for per-control compliance (ENS and ISO/IEC 27001:2022), which is why those panels live in this phase's dashboard, not in the Phase 1 summary dashboard.

### Automated

```bash
sudo bash install_sync.sh
```

The installer:
1. Detects Python 3 and installs the `requests` library if missing
2. Reads credentials automatically from `wazuh-install-files.tar` (searched in `/root`, `/home/*`, `/tmp`, `/var/tmp`) — prompts interactively if not found
3. Tests connectivity to the Wazuh API and OpenSearch
4. Copies the sync script to `/opt/ENS-Wazuh-integration/tools/`
5. Runs an initial sync
6. Creates `/etc/cron.d/ens-sca-sync` (runs every 15 minutes as root)
7. Imports `ens_sca_checks_dashboard.ndjson` into OpenSearch Dashboards

If OpenSearch Dashboards runs on a non-default port or host:

```bash
sudo OSD_HOST=https://<dashboard IP>:5601 bash install_sync.sh
```

### TLS

Every connection is verified; `-k` / `verify=False` are gone.

| Endpoint | How it is verified | Override |
|----------|--------------------|----------|
| Wazuh API (`WAZUH_HOST`, default `https://localhost:55000`) | **Pinned** to the API's own certificate file (`https.cert` in `api.yaml`, default `/var/ossec/api/configuration/ssl/server.crt`). Wazuh creates that self-signed certificate once and never renews it (valid one year), so a CA/expiry check would break after a year; the pin keeps working and still rejects any other certificate. | `WAZUH_CA=<CA bundle>` for a CA-signed API certificate (e.g. remote API); `WAZUH_CERT=<file>` to pin another certificate |
| Indexer (`OS_HOST`) | Wazuh root CA (`/etc/wazuh-indexer/certs/root-ca.pem`, else `/etc/filebeat/certs/root-ca.pem`), with hostname check. The certificate only lists the IPs/names of Wazuh's `config.yml` (never `localhost`), so the default host is the one Filebeat uses (`/etc/filebeat/filebeat.yml`), else `https://127.0.0.1:9200` (all-in-one). | `OS_HOST=https://<indexer IP>:9200`, `OS_CA=<CA bundle>` |
| Dashboards import (`OSD_HOST`) | Same CA as the indexer; default host = indexer host, port 443 | `OSD_HOST` |

Wazuh's root CA has no `keyUsage` extension, which Python ≥ 3.13 rejects in its strict
X.509 mode; the sync tool relaxes only that flag (chain, expiry and hostname are still checked).

```bash
# What would be used, without connecting
sudo python3 tools/sync_sca_to_opensearch.py --show-tls
# Test authentication and TLS for both endpoints
sudo python3 tools/sync_sca_to_opensearch.py --check-connection
```

Skipping verification is possible but must be explicit: `--insecure` (sync tool,
`install_sync.sh`, `deploy_sca_agents.sh`) or `ENS_TLS_INSECURE=1`. The tool then logs a warning on every run.

> **Upgrading from an earlier version:** re-run `sudo bash install_sync.sh`. It tests the
> TLS connection before installing and stops with the reason if it fails. The cron file it
> writes no longer pins `OS_HOST=https://localhost:9200` (that name is not in the indexer
> certificate); it only keeps the overrides you set.

### Manual setup

```bash
# Install dependency
pip3 install requests

# Run as root — credentials are read automatically from wazuh-install-files.tar
# if it exists in /root, /home/*, /tmp or /var/tmp
sudo python3 tools/sync_sca_to_opensearch.py --dry-run

# Or pass credentials explicitly
sudo WAZUH_USER=wazuh WAZUH_PASS='xxx' OS_USER=admin OS_PASS='xxx' \
  python3 tools/sync_sca_to_opensearch.py
```

> **Important:** Run as `root` (or with `sudo`). The `wazuh-install-files.tar` has 700 permissions and is only readable by root.

### Credentials

The script reads credentials from `wazuh-install-files.tar` automatically. The required users are:

| Variable | User | Source in tar |
|----------|------|---------------|
| `WAZUH_USER` | `wazuh` or `wazuh-wui` | `api_username:` entry |
| `WAZUH_PASS` | (generated) | `api_password:` entry |
| `OS_USER` | `admin` | `username: admin` entry |
| `OS_PASS` | (generated) | `password:` entry |

To verify what the tar contains:

```bash
sudo tar -xOf ~/wazuh-install-files.tar \
  $(sudo tar -tf ~/wazuh-install-files.tar | grep -i password)
```

### Available flags

| Flag | Description |
|------|-------------|
| `--dry-run` | Fetch data from API but do not write to OpenSearch |
| `--diagnose` | List agents, show available SCA policies per agent, identify why 0 docs may occur |
| `--include-manager` | Also sync SCA checks from the manager itself (agent 000) |
| `--show-tls` | Print the hosts and TLS verification that would be used, and exit |
| `--check-connection` | Only authenticate to the Wazuh API and read the indexer health |
| `--insecure` | Do not verify TLS certificates (also `ENS_TLS_INSECURE=1`) |

```bash
# Diagnose why 0 documents are indexed
sudo python3 tools/sync_sca_to_opensearch.py --diagnose

# Include the manager's own SCA results
sudo python3 tools/sync_sca_to_opensearch.py --include-manager
```

### Cron job

The automated installer creates `/etc/cron.d/ens-sca-sync`. To edit the schedule or add `--include-manager`:

```bash
sudo nano /etc/cron.d/ens-sca-sync
```

Default content (credentials and any TLS override you set are written as variables above the schedule line):

```
*/15 * * * * root python3 /opt/ENS-Wazuh-integration/tools/sync_sca_to_opensearch.py >> /var/log/ens-sca-sync.log 2>&1
```

Each run also deletes, for the agents and policies it refreshed, documents of checks that no
longer exist (for example after the check IDs were renumbered), so the dashboard does not show
stale results.

Watch the sync log:

```bash
tail -f /var/log/ens-sca-sync.log
```

### Import the check-level dashboard

1. **Stack Management → Saved Objects → Import**
2. Upload `dashboards/ens_sca_checks_dashboard.ndjson`
3. Navigate to **Dashboards → ENS — SCA Check-Level Compliance**

Panels included:

| Panel | Description |
|-------|-------------|
| Passed checks | Total checks with result `passed` |
| Pass / Fail pie | Distribution of results |
| Results by ENS level | Stacked bar: Básico / Medio / Alto |
| Compliance by agent | Per-agent pass/fail breakdown |
| Top failing controls | ENS controls with most failures |
| Failed checks table | Full list with title, level, agent, remediation |
| ENS compliance % by control | Stacked % passed/failed per ENS control |
| ENS control detail table | Control → nivel → resultado → agentes únicos + checks |
| ENS compliance by agent × control | Drill-down: equipo → control ENS → resultado |
| ISO 27001 compliance % by control | Stacked % passed/failed per ISO/IEC 27001:2022 control |
| ISO 27001 control detail table | Control → resultado → agentes únicos + checks |
| ISO 27001 compliance by agent × control | Drill-down: equipo → control ISO 27001 → resultado |
| ENS ↔ ISO 27001 crosswalk | Control ENS → control ISO 27001 → resultado, from live data (validates `docs/iso27001_mapping.md`) |

---

## Deploying SCA policies to agents

By default, the SCA policies run on the Wazuh manager itself. To audit remote agents, deploy the policies via **Wazuh groups** — the manager pushes the files automatically to all agents in the group.

### Automated script (recommended)

```bash
sudo bash deploy_sca_agents.sh
```

The script:
1. Reads Wazuh API credentials from `wazuh-install-files.tar` automatically
2. Queries the Wazuh API for all active agents and detects their OS
3. Creates the `ens-linux` and `ens-windows` groups if they do not exist
4. Copies the policy files to the group shared directories
5. Writes the `agent.conf` for each group
6. Assigns each agent to the correct group based on its OS

Available flags:

| Flag | Description |
|------|-------------|
| `--dry-run` | Show what would be done without making any changes |
| `--force-scan` | Trigger an immediate SCA scan on all assigned agents |
| `--no-assign` | Create groups and copy files only; skip agent assignment |

```bash
# Preview without changes
sudo bash deploy_sca_agents.sh --dry-run

# Deploy and force immediate scans
sudo bash deploy_sca_agents.sh --force-scan
```

### From the web UI

The web UI does not support uploading arbitrary files to a group — SCA policy files must be copied via the CLI. What you **can** do from the UI:

1. **Management → Groups → Add new group** — name it `ens-linux`
2. **Groups → ens-linux → Edit group configuration** — paste the `agent.conf` block (after copying the policy file via CLI)
3. **Agents → select agent → Groups → Assign group → ens-linux**

### From the command line (manual)

```bash
# Create the group
/var/ossec/bin/agent_groups -a -g ens-linux

# Copy the policy into the group's shared directory
sudo cp /var/ossec/ruleset/sca/ens_linux.yml /var/ossec/etc/shared/ens-linux/
sudo chown wazuh:wazuh /var/ossec/etc/shared/ens-linux/ens_linux.yml

# Create the group configuration
sudo tee /var/ossec/etc/shared/ens-linux/agent.conf <<'EOF'
<agent_config>
  <sca>
    <policies>
      <policy>etc/shared/ens_linux.yml</policy>
    </policies>
  </sca>
</agent_config>
EOF

# Assign an agent to the group (replace 001 with the agent ID)
/var/ossec/bin/agent_groups -a -i 001 -g ens-linux

# List agents in the group
/var/ossec/bin/agent_groups -l -g ens-linux

# Force an immediate SCA scan
/var/ossec/bin/agent_control -r -u 001
```

### For Windows agents

```bash
/var/ossec/bin/agent_groups -a -g ens-windows
sudo cp /var/ossec/ruleset/sca/ens_windows.yml /var/ossec/etc/shared/ens-windows/
sudo chown wazuh:wazuh /var/ossec/etc/shared/ens-windows/ens_windows.yml

sudo tee /var/ossec/etc/shared/ens-windows/agent.conf <<'EOF'
<agent_config>
  <sca>
    <policies>
      <policy>etc/shared/ens_windows.yml</policy>
    </policies>
  </sca>
</agent_config>
EOF

/var/ossec/bin/agent_groups -a -i <agent_id> -g ens-windows
/var/ossec/bin/agent_control -r -u <agent_id>
```

### Verify the policy reached the agent

```bash
# On the manager — check the agent received the file
ls /var/ossec/etc/shared/ens-linux/

# Check the agent's SCA log (on the agent or via manager logs)
grep -i "ens_linux" /var/ossec/logs/ossec.log | tail -10

# Confirm via diagnose mode (shows all policies per agent)
sudo python3 tools/sync_sca_to_opensearch.py --diagnose
```

The policy synchronisation typically takes 1–2 minutes. After the first scan completes, run the sync tool to index the results.

---

## Troubleshooting

### 0 documents indexed

Run the diagnose mode to identify the cause:

```bash
sudo python3 tools/sync_sca_to_opensearch.py --diagnose
```

| Symptom | Cause | Fix |
|---------|-------|-----|
| No active agents listed | No agents connected | Install and register agents |
| No SCA policies found for an agent | First scan not yet run | Force scan: `agent_control -r -u <id>` |
| ENS policies not in agent list | Policy not deployed to agent | Follow the group deployment steps above |
| Only manager (000) has ENS data | No remote agents with ENS | Add `--include-manager` flag |
| 401 Unauthorized on Wazuh API | Wrong credentials | Check `WAZUH_USER` / `WAZUH_PASS` |
| `TLS verification failed ... Hostname mismatch` | `OS_HOST` is not a name/IP in the indexer certificate | `OS_HOST=https://<indexer IP from config.yml>:9200` |
| `TLS verification failed ... Fingerprints did not match` | The API at `WAZUH_HOST` is not the local one, or uses another certificate | `WAZUH_CA=<CA bundle>` or `WAZUH_CERT=<its certificate>` |

### Dashboard fields missing

If panels show "Could not locate index-pattern field":

1. Wait for the first sync to complete and create the `ens-sca-checks` index
2. Refresh the index pattern: **Stack Management → Index Patterns → ens-sca-checks → ⟳**

### SCA policy skipped by Wazuh

Check the manager log for parse errors:

```bash
grep -i "ens_linux\|ens_windows\|Invalid check" /var/ossec/logs/ossec.log | tail -20
```

Run the full diagnostic script:

```bash
sudo bash tests/diagnose_sca.sh admin <opensearch-password>
```

---

## Detection rules design

A Wazuh child rule (`<if_sid>`) with no extra condition does not *tag* its parent's alert, it
**replaces** it: the event loses the original rule ID, its MITRE / PCI DSS / GDPR tags, the
frequency rules that count the parent (`if_matched_sid`, e.g. 5763, 5720, 5551, 5712) and any
active response bound to it. Earlier versions of this project did that, and on a real
wazuh-manager 4.14.11 it relabelled failed SSH passwords, swapped useradd/groupadd/userdel,
raised nightly log rotation to level 12 and silenced brute-force detection.

So:

- **Stock Wazuh alerts are left untouched.** [rules/ens_rule_map.json](rules/ens_rule_map.json)
  maps Wazuh rule IDs to ENS controls and ISO 27001; the dashboard finds them by `rule.id`.
  `python3 tools/ens_rule_map.py --list` prints the mapping, `--write` regenerates the
  dashboard queries after editing it.
- **[rules/ens_detection_rules.xml](rules/ens_detection_rules.xml) only adds detections** Wazuh
  does not have, each with its own condition and all of its parent's groups and MITRE IDs:
  user added to `wheel`/`admin`/`root`/`docker`/`lxd` (100233, 100234; Wazuh only raises
  `sudo`), change to `/etc/passwd`, `shadow`, `sudoers` or `sshd_config` (100302), and a
  log under `/var/log` truncated in place (100340; rotation is not affected).
- **[tests/ruleset](tests/ruleset)** loads both into a real `wazuh/wazuh-manager` container
  (CI) and fails if any test log fires a different rule or level than stock Wazuh, apart from
  those four declared detections. It also loads the SCA policies and fails if Wazuh rejects
  one for duplicated check IDs.

To filter ENS alerts in Discover: `rule.id: (5716 or 5760 or 5503 ...)` — the per-control
queries are in the "ENS — Alerts by Control" visualization.

SCA check IDs are 90xxx (`ens_linux`), 91xxx (`ens_windows`) and 92xxx
(`ens_windows_remote`): Wazuh skips a whole policy whose check IDs are already used by another
policy loaded on the node, and the previous 30xxx/31xxx ranges overlapped with CIS policies
shipped with Wazuh (Rocky Linux 8, Amazon Linux 2023, macOS 13, HP-UX).

---

## ENS Controls Coverage

Every row below is also tagged with its ISO/IEC 27001:2022 Annex A equivalent — see [docs/iso27001_mapping.md](docs/iso27001_mapping.md) for the full ENS ↔ ISO 27001 crosswalk, including the controls that require manual evidence.

### Automated (SCA + Rules)

| Family | Control | Description | Level | ISO 27001:2022 |
|--------|---------|-------------|-------|-----------------|
| op.acc | op.acc.1 | Identification | Básico | 5.16 |
| op.acc | op.acc.2 | Access requirements | Básico | 5.15 |
| op.acc | op.acc.3 | Segregation of duties | Medio | 5.3 |
| op.acc | op.acc.4 | Access rights management | Básico | 5.18 |
| op.acc | op.acc.6 | Authentication (org users), incl. passwords (R1) and remote access (R9) | Básico | 8.5, 5.17, 8.20 |
| op.exp | op.exp.2 | Security configuration | Básico | 8.9, 8.20 |
| op.exp | op.exp.3 | Security configuration management | Básico | 8.9 |
| op.exp | op.exp.4 | Security maintenance and updates | Básico | 8.8 |
| op.exp | op.exp.5 | Change management | Medio | 8.32 |
| op.exp | op.exp.6 | Malware protection | Básico | 8.7 |
| op.exp | op.exp.7 | Incident management | Básico | 5.26 |
| op.exp | op.exp.8 | Activity logging (clock, retention, log access control) | Básico | 8.15, 8.17 |
| op.exp | op.exp.9 | Incident management records | Básico | 5.28 |
| op.mon | op.mon.1 | Intrusion detection | Básico | 8.16, 8.20 |
| mp.com | mp.com.2 | Confidentiality | Medio | 8.24 |
| mp.com | mp.com.3 | Integrity and authenticity | Básico | 8.24 |
| mp.eq | mp.eq.2 | Workstation lock | Medio | 8.1 |
| mp.si | mp.si.2 | Cryptography (storage) | Medio | 8.24 |
| mp.info | mp.info.6 | Backups | Básico | 8.13 |
| mp.s | mp.s.4 | Denial of service protection | Medio | 8.6 |

### Requires manual evidence

| Family | Control | Description |
|--------|---------|-------------|
| org.* | org.1–4 | Policies, procedures, authorizations |
| mp.if | mp.if.1–7 | Physical facilities |
| mp.per | mp.per.1–5 | Personnel management |
| mp.si | mp.si.1–5 | Physical media handling |

---

## Project structure

```
ENS-Wazuh-integration/
├── sca/
│   ├── ens_linux.yml                   # SCA policy for Linux agents (check IDs 90xxx)
│   ├── ens_windows.yml                 # SCA policy for Windows agents (91xxx)
│   └── ens_windows_remote.yml          # Windows checks from a registry snapshot (92xxx)
├── rules/
│   ├── ens_rule_map.json               # Wazuh rule ID → ENS / ISO 27001 mapping
│   └── ens_detection_rules.xml         # Additive ENS detection rules
├── dashboards/
│   ├── ens_dashboard.ndjson            # Summary dashboard (wazuh-alerts-*)
│   └── ens_sca_checks_dashboard.ndjson # Check-level dashboard (ens-sca-checks)
├── tools/
│   ├── sync_sca_to_opensearch.py       # Wazuh API → OpenSearch bridge
│   ├── ens_rule_map.py                 # Checks the rule map; writes the dashboard queries
│   └── collect_registry.py             # Registry snapshot for ens_windows_remote.yml
├── docs/
│   ├── controls_mapping.md             # Full ENS ↔ Wazuh mapping reference
│   ├── iso27001_mapping.md             # ENS ↔ ISO/IEC 27001:2022 controls crosswalk
│   └── installation_guide.md          # Detailed installation guide
├── tests/
│   ├── validate_sca.py                 # SCA policy syntax validation script
│   ├── ruleset/                        # Rules + SCA tested in a real wazuh-manager (CI)
│   └── diagnose_sca.sh                 # Diagnostic script for missing compliance fields
├── install.sh                          # Phase 1: core installer
├── install_sync.sh                     # Phase 2: API sync installer
├── deploy_sca_agents.sh                # Deploy SCA policies to agents via groups
├── uninstall.sh                        # Core uninstaller
└── uninstall_sync.sh                   # Sync tool uninstaller
```

---

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

Areas where help is especially needed:
- Windows SCA policy checks
- Additional op.exp and mp.com checks
- OpenSearch dashboard improvements
- Translations and documentation

---

## References

- [Real Decreto 311/2022 — BOE](https://www.boe.es/boe/dias/2022/05/03/pdfs/BOE-A-2022-7191.pdf)
- [CCN-CERT ENS Portal](https://ens.ccn.cni.es)
- [Wazuh SCA Documentation](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/)
- [Wazuh Rules Documentation](https://documentation.wazuh.com/current/user-manual/ruleset/custom-rules/)
- [Wazuh Groups Documentation](https://documentation.wazuh.com/current/user-manual/reference/centralized-configuration.html)

---

## Security

Found a vulnerability (credential handling, a check/rule that could report
false compliance, etc.)? See [SECURITY.md](SECURITY.md) — please don't open
a public issue for it.

---

## License

This project is licensed under the **GNU General Public License, version 2 or (at your option)
any later version** (SPDX: `GPL-2.0-or-later`). [LICENSE](LICENSE) holds the unmodified GPL-2.0
text; the project's copyright and contact notice, with the "or any later version" grant, is in
[COPYRIGHT](COPYRIGHT).

- Every script, policy and rule file carries an `SPDX-License-Identifier: GPL-2.0-or-later`
  header. Files that can't hold a comment, such as the dashboard `.ndjson` exports and the
  documentation, are under the same license.
- The "or later" clause lets you use the project under GPL-3.0, so it can be combined with
  Apache-2.0 code (OpenSearch, the Wazuh dashboard) as long as the combined work is
  distributed under GPL-3.0.

---

## Author

Maintained by **Alfredo Ramírez**, Wazuh Ambassador.
https://wazuh.com/ambassadors/alfredo-ramirez/
