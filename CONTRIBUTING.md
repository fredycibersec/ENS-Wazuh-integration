# Contributing to ENS Wazuh Integration

Thank you for your interest in contributing. This project maps the Spanish National Security Framework (ENS, Real Decreto 311/2022) to Wazuh checks and detection rules. Contributions that improve coverage, accuracy, or usability are very welcome.

---

## Table of contents

1. [Reporting issues](#reporting-issues)
2. [Development setup](#development-setup)
3. [Contributing SCA checks](#contributing-sca-checks)
4. [Contributing detection rules](#contributing-detection-rules)
5. [Contributing to the dashboard](#contributing-to-the-dashboard)
6. [Updating the controls mapping](#updating-the-controls-mapping)
7. [Pull request process](#pull-request-process)
8. [Licensing](#licensing)

---

## Reporting issues

Use [GitHub Issues](https://github.com/fredycibersec/ENS-Wazuh-integration/issues) to report bugs or suggest improvements. Please include:

- Wazuh version (`/var/ossec/bin/wazuh-control info`)
- OS and distribution of the affected agent
- The full error message or unexpected behaviour
- Steps to reproduce

---

## Development setup

No special tooling is required. To validate your changes locally before opening a PR:

```bash
# Install the YAML parser
pip install pyyaml

# Validate both SCA policies
python3 tests/validate_sca.py --check-duplicates sca/*.yml
python3 tools/ens_rule_map.py --check
```

CI also runs `tests/ruleset/run_ruleset_tests.sh`, which needs Docker: it loads the rules and
SCA policies into a real `wazuh/wazuh-manager` and fails if they change what stock Wazuh
reports or if Wazuh rejects a policy (see [Contributing detection rules](#contributing-detection-rules)).

The validator checks:
- YAML syntax
- Required fields (`id`, `title`, `description`, `compliance`, `condition`, `rules`)
- Check ID uniqueness across files (`--check-duplicates`)
- Valid ENS levels (`Básico`, `Medio`, `Alto`)
- Presence of `ens` and `ens_nivel` compliance tags

---

## Contributing SCA checks

### Check ID ranges

IDs are allocated by ENS control family. Use the next available ID within the correct range.
Check IDs must be unique across **every** policy loaded on a node, including the CIS policies
bundled with Wazuh: Wazuh skips the whole policy otherwise ("Found duplicated check ID"). Wazuh's
own policies use IDs below 50000, so this project uses 90000–92999:

| ENS family | ID range      |
|------------|---------------|
| op.acc     | 90001 – 90099 |
| op.exp     | 90100 – 90199 |
| op.mon     | 90200 – 90299 |
| mp.com     | 90300 – 90399 |
| mp.eq      | 90400 – 90499 |
| mp.info    | 90500 – 90599 |
| mp.s       | 90600 – 90699 |
| mp.sw      | 90700 – 90799 |

These are the `ens_linux.yml` ranges. `ens_windows.yml` uses the same layout in 91xxx (same
last three digits for the same control) and `ens_windows_remote.yml`, which evaluates the
Windows checks from a registry snapshot, the same in 92xxx.

New families not listed above: open an issue first to agree on a range.

### Required structure

Every check must include the `ens` and `ens_nivel` compliance tags. Example:

```yaml
- id: 90036
  title: "Ensure SSH MaxAuthTries is set to 4 or less [op.acc.6] [Básico]"
  description: "Limit the number of authentication attempts per connection."
  rationale: "Reduces exposure to brute-force attacks. Required by ENS op.acc.6."
  remediation: "Set 'MaxAuthTries 4' in /etc/ssh/sshd_config and restart sshd."
  compliance:
    - ens: "op.acc.6"
    - ens_nivel: "Básico"
  condition: all
  rules:
    - 'f:$sshd_config -> r:^\s*MaxAuthTries\s+[1-4]\s*$'
```

**Title format:** `"<description> [<ens_control>] [<level>]"` — the tags in brackets make the check self-describing in the Wazuh UI.

**ENS level values** (case-sensitive): `Básico`, `Medio`, `Alto`.

### Guidelines

- One check per configuration item. Prefer narrow, actionable checks over broad ones.
- `rationale` must reference the ENS control explicitly.
- `remediation` must give a concrete, copy-pasteable fix.
- Test the check against a real agent before submitting. Include a brief note in the PR description on how it was tested.
- Windows checks go in `ens_windows.yml` (91xxx, same last three digits as the Linux range of the control family); if the check can be evaluated from the registry snapshot, add it to `ens_windows_remote.yml` as 92xxx and to `tools/collect_registry.py`.

---

## Contributing detection rules

### First: map, do not re-tag

If Wazuh already has a rule for the event, **add it to [`rules/ens_rule_map.json`](rules/ens_rule_map.json)**
(its `ens` controls and `iso27001` equivalents) and run `python3 tools/ens_rule_map.py --write`
to update the dashboard queries. Do **not** write an `<if_sid>` child just to add ENS groups: a
child rule replaces its parent's alert, so the event loses the original rule ID and tags, frequency
rules counting the parent (`if_matched_sid`) stop firing and active responses bound to it stop
running.

### Additive rules

[`rules/ens_detection_rules.xml`](rules/ens_detection_rules.xml) is only for detections Wazuh does
not have. A rule there must:

- have its **own condition** (`<match>`, `<field>`, …) narrower than its parent, and a level
  not lower than the parent's;
- copy **all** of its parent's groups, including those of the `<group name="...">` block the
  parent sits in (e.g. `ossec`, `syslog`), and its MITRE IDs, then add `ENS_<control>` and
  `ISO27001_<control>` / `iso_27001_<control>` groups (e.g. `ENS_op.acc.4`, `ISO27001_5.18`);
- have a parent that no rule depends on through `if_matched_sid` (look it up in Wazuh's
  `ruleset/rules`);
- be added to `rules/ens_rule_map.json` with `"source": "ens"` and the same controls;
- come with a case in [`tests/ruleset/cases.json`](tests/ruleset/cases.json):
  `"expect": {"ens": "<new id>", "parent": "<parent id>"}`, plus a case with `"expect": "same"`
  for a log of the parent that must *not* trigger it.

```xml
<rule id="100233" level="9">
  <if_sid>2946</if_sid>
  <field name="group">^wheel$|^admin$|^root$|^docker$|^lxd$</field>
  <description>ENS op.acc.4: User $(dstuser) added to administrative group $(group)</description>
  <mitre>
    <id>T1136</id>
  </mitre>
  <group>syslog,yum,pci_dss_10.2.5,gpg13_7.9,gpg13_4.13,gdpr_IV_32.2,ENS_op.acc.4,ISO27001_5.18,iso_27001_5.18,</group>
</rule>
```

### Rule ID ranges

| ENS family | ID range        |
|------------|-----------------|
| op.acc     | 100200 – 100299 |
| op.exp     | 100300 – 100399 |
| op.mon     | 100400 – 100499 |
| mp.com     | 100500 – 100599 |
| mp.s       | 100600 – 100699 |

### Testing

`tests/ruleset/run_ruleset_tests.sh [image]` (Docker; default `wazuh/wazuh-manager:4.14.11`)
runs every case through `wazuh-logtest` with the stock ruleset and with the ENS rules, and fails
on any difference that is not a declared ENS detection. It also checks the rule map against that
Wazuh's ruleset and loads the SCA policies.

---

## Contributing to the dashboard

The dashboard is exported as `dashboards/ens_dashboard.ndjson` (OpenSearch saved objects).

To modify it:
1. Import the current `ens_dashboard.ndjson` into your OpenSearch Dashboards instance.
2. Make your changes in the UI.
3. Export the updated objects: **Stack Management → Saved Objects → Export**.
4. Select all ENS objects and export as NDJSON.
5. Before committing, run the following to strip the `migrationVersion` field (causes import errors on older versions):

```bash
python3 - <<'EOF'
import json
with open('dashboards/ens_dashboard.ndjson') as f:
    lines = [l.strip() for l in f if l.strip()]
out = []
for line in lines:
    obj = json.loads(line)
    obj.pop('migrationVersion', None)
    out.append(json.dumps(obj, ensure_ascii=False))
with open('dashboards/ens_dashboard.ndjson', 'w') as f:
    f.write('\n'.join(out) + '\n')
print(f"Processed {len(out)} objects.")
EOF
```

Any new visualization that references ENS compliance fields (`data.sca.check.compliance.ens`, `data.sca.check.compliance.ens_nivel`, etc.) should also be added to the `fields` list in the `index-pattern` object within the ndjson.

---

## Updating the controls mapping

`docs/controls_mapping.md` is the authoritative reference table. When you add checks or rules that cover a new ENS control, update the table accordingly:

- Add the SCA check IDs to the **SCA Check IDs** column.
- Add the rule IDs to the **Rule IDs** column.
- If a control was previously listed as manual-only, move it to the automated section.

---

## Pull request process

1. Fork the repository and create a branch from `main`.
2. Make your changes following the conventions above.
3. Run `python3 tests/validate_sca.py sca/ens_linux.yml sca/ens_windows.yml` and fix any errors.
4. Update `docs/controls_mapping.md` if your change affects ENS control coverage.
5. Add a brief entry to `CHANGELOG.md` under `[Unreleased]`.
6. Open a PR with a clear description of:
   - Which ENS control(s) are affected
   - What was added or changed and why
   - How the change was tested

PRs that fail the SCA validator or that are missing compliance tags will be asked to fix those before merging.

---

## Licensing

Contributions are accepted under the project license, `GPL-2.0-or-later` (see [LICENSE](LICENSE) and [COPYRIGHT](COPYRIGHT)).
Start every new script, policy or rule file with an SPDX header, after the shebang if there is one:

```
# SPDX-License-Identifier: GPL-2.0-or-later           (shell, Python, PowerShell, YAML)
<!-- SPDX-License-Identifier: GPL-2.0-or-later -->    (XML)
```

Only add code from other projects if its license is compatible with `GPL-2.0-or-later`, and say
where it came from in the PR. Apache-2.0 code makes the combined work GPL-3.0; say so in the PR.

---

## Security

Please do not open a public issue for a security vulnerability (credential
handling, a check/rule that could report false compliance, etc.) — see
[SECURITY.md](SECURITY.md).

## Questions

Open a [GitHub Discussion](https://github.com/fredycibersec/ENS-Wazuh-integration/discussions) for questions that are not bug reports or feature requests.
