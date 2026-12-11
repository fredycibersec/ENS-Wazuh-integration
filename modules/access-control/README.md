# Module: access-control (ENS op.acc.3 / op.acc.4 / op.acc.5 / op.acc.6)

Access control **of the SIEM itself**. The base policies audit the endpoints. This module checks who can
get into Wazuh and with what rights, which matters because Wazuh holds the logs of everything else.

| ENS | ISO 27001:2022 | What |
|---|---|---|
| op.acc.5 / op.acc.6 Mecanismos de autenticación | 5.17, 8.5 | Weekly audit: are Wazuh's **default passwords** still valid? |
| op.acc.3 Segregación de funciones / op.acc.4 Gestión de derechos de acceso | 5.15, 5.18, 8.2 | **Read-only dashboard users** for auditors, management or level-1 staff, so nobody who only needs to look logs in as `admin` |

## 1. Default-credentials audit

Wazuh components ship with publicly known passwords:
- indexer demo users: `admin/admin`, `kibanaserver/kibanaserver`, `kibanaro`, `logstash`, `readall`,
  `snapshotrestore`, `anomalyadmin`;
- Wazuh API: `wazuh/wazuh`, `wazuh-wui/wazuh-wui`;
- the Docker images' `wazuh-wui` password.

Step-by-step installs, Docker deployments and old images often keep them. The indexer listens on all
interfaces by default, so anyone who reaches port 9200 is `admin`.

`ens_credentials_audit.py` (weekly cron) **only tries to log in** with those pairs, one read-only call each:
- indexer: `GET /_plugins/_security/authinfo`;
- Wazuh API: `POST /security/user/authenticate`.

It changes nothing. **Passwords never appear in events or alerts**: only component, endpoint and user names.

| Rule | Level | Meaning |
|---|---|---|
| 100241 | 12 | Default passwords still valid on a component (one alert per component, listing the users) |
| 100242 | 3 | Audit finished (summary) |
| 100243 | 7 | Audit INCOMPLETE: a component could not be reached, so it was not checked |

The indexer URL is read from `/etc/filebeat/filebeat.yml`. Override it, or add your own "known bad"
pairs, in `/var/ossec/etc/ens_access.conf`. Expect the audit's failed logins in the indexer/API logs:
that is the test.

To fix what it finds, follow Wazuh's *Password management* guide (`wazuh-passwords-tool.sh`).
Changing passwords restarts the indexer, Filebeat and the dashboard: plan it.

## 2. Read-only dashboard user

```bash
# On the indexer node (uses its admin certificate) or with INDEXER_ADMIN_USER/PASS.
# WAZUH_RUNAS_* is optional: the dashboard's API user, to also test the API layer.
WAZUH_ADMIN_USER=<api admin> WAZUH_ADMIN_PASS=... \
WAZUH_RUNAS_USER=wazuh-wui WAZUH_RUNAS_PASS=... \
  bash /var/ossec/integrations/ens_create_readonly_user.sh auditor
```

It sets up the three layers involved, then **proves** the result:

1. **Indexer.**
   - Role `ens_readonly`: `read` on `wazuh-*` and on the saved objects (`.kibana*`), `cluster_composite_ops_ro`, nothing else.
   - The internal user is mapped to `ens_readonly` and to `kibana_read_only`. The Wazuh dashboard ships with
     `opensearch_security.readonly_mode.roles: ["kibana_read_only"]`, which gives that user a read-only UI.
2. **Wazuh server API.** The dashboard calls the API *run_as* the logged-in user. A security rule
   `ens_readonly_<user>` maps that user name to the built-in Wazuh role `readonly`. Without it, the Wazuh
   pages of the dashboard show nothing for that user.
3. **Checks**, run as the new user:
   - can search alerts;
   - cannot write to an index or to the saved objects;
   - cannot read the security config;
   - through run_as: can list agents, cannot delete them.

Re-running it is safe: the role is updated, the password reset, and other users already mapped to those
roles are kept. The password is generated unless you pass `--password`. It is printed once and stored nowhere.

## Install

```bash
sudo bash install.sh     # rules 100240-100243, audit + weekly cron, helper script
```

`install.sh` runs the audit once in dry-run mode at the end, so you see the result immediately.

## Tested

- Clean managers 4.7.5, 4.9.2 and 4.14.11 against a lab indexer that still had its demo users:
  - found the 7 indexer users and the API defaults, including the Docker `wazuh-wui` password on 4.7/4.9;
  - one 100241 alert per component;
  - an unreachable indexer gives 100243;
  - uninstall works.
- Read-only user on a full 4.14.11 stack (manager + indexer + dashboard).
  Results through the **dashboard's own endpoints**:

| | admin | auditor |
|---|---|---|
| find saved objects | 200 | 200 |
| create a dashboard | 200 | **403** |
| Wazuh API: list agents | 200 | 200 |
| Wazuh API: delete agents | allowed | **403** |
