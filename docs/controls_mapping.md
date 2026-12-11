# ENS Controls Mapping — Wazuh

Full reference mapping between ENS (Real Decreto 311/2022) controls and Wazuh SCA checks and detection rules.

**Rule IDs** are Wazuh's own rules, mapped in [`rules/ens_rule_map.json`](../rules/ens_rule_map.json)
and found by `rule.id` (their alerts are not modified), plus the additive ENS rules in
[`rules/ens_detection_rules.xml`](../rules/ens_detection_rules.xml), marked \*. Wazuh rule IDs
and levels are those of the Wazuh 4.x ruleset (checked against wazuh-manager 4.14.11 in CI).
`ens_windows_remote.yml` uses the same checks as `ens_windows.yml` numbered 92xxx instead of 91xxx.
Rules 5752, 5753 and 5759 are level 2 in Wazuh, below the default `log_alert_level` (3): they are
only indexed if you lower it.

Every check and rule below is also tagged with its equivalent ISO/IEC 27001:2022 Annex A control — see [`iso27001_mapping.md`](iso27001_mapping.md) for the full ENS ↔ ISO 27001 correspondence table and the `compliance.iso_27001` / `ISO27001_<control>` filters.

| ENS Control | Description | Level | SCA Check IDs (Linux) | SCA Check IDs (Windows) | Wazuh rule IDs | Type |
|-------------|-------------|-------|-----------------------|-------------------------|----------|------|
| **op.acc.1** | Identificación | Básico | 90001–90006 | — | 5503, 5715, 5716, 5760, 100302\* | SCA + Rules |
| **op.acc.2** | Requisitos de acceso | Básico | — | — | 5555 | Rules |
| **op.acc.3** | Segregación de funciones y tareas | Medio | 90020–90022 | 91034 | 2947, 2961, 5401, 5402, 5403, 5404, 100233\*, 100234\* | SCA + Rules |
| **op.acc.4** | Proceso de gestión de derechos de acceso | Básico | — | — | 2947, 2961, 5901, 5902, 5903, 5904, 100233\*, 100234\* | Rules |
| **op.acc.6** | Mecanismo de autenticación (usuarios de la organización), incl. R1 contraseñas y R9 acceso remoto | Básico/Medio | 90010–90014, 90030–90035, 90040–90042 | 91010, 91011, 91030, 91032, 91033, 91035, 91036 | 5503, 5702, 5710, 5715, 5716, 5752, 5753, 5759, 5760, 40111, 100302\* | SCA + Rules |
| **op.exp.2** | Configuración de seguridad | Básico/Medio | 90100–90108, 90321–90325, 90600–90602 | 91102 | — | SCA |
| **op.exp.3** | Gestión de la configuración de seguridad | Básico | — | — | 550, 554, 100302\* | Rules |
| **op.exp.4** | Mantenimiento y actualizaciones de seguridad | Básico | 90700 | 91700 | — | SCA |
| **op.exp.5** | Gestión de cambios | Medio | — | — | 550, 554 | Rules |
| **op.exp.6** | Protección frente a código dañino | Básico | 90110 | 91100, 91101 | 513, 521 | SCA + Rules |
| **op.exp.7** | Gestión de incidentes | Básico | — | — | 5551, 5703, 5712, 5720, 5763, 40111, 40112 | Rules |
| **op.exp.8** | Registro de la actividad (R2 reloj, R3 retención, R4 control de acceso) | Básico/Medio | 90120–90126, 90130, 90131 | 91120, 91121, 91200 | 592, 80702, 80703, 100340\* | SCA + Rules |
| **op.exp.9** | Registro de la gestión de incidentes | Básico | — | — | 5551, 5703, 5712, 5720, 5763, 40112 | Rules |
| **op.mon.1** | Detección de intrusión | Básico | 90200, 90201 | 91031 | 5104, 40601 | SCA + Rules |
| **mp.com.2** | Protección de la confidencialidad | Medio | 90300, 90301 | 91302 | 5752, 5753, 5759 | SCA + Rules |
| **mp.com.3** | Protección de la integridad y de la autenticidad | Básico | 90310 | — | 5702 | SCA + Rules |
| **mp.eq.2** | Bloqueo de puesto de trabajo | Medio | 90400 | 91400 | — | SCA |
| **mp.si.2** | Criptografía | Medio | 90500 | — | — | SCA |
| **mp.info.6** | Copias de seguridad | Básico | 90510 | — | — | SCA |
| **mp.s.4** | Protección frente a la denegación de servicio | Medio | 90320 | — | — | SCA |

"Level" is the lowest level (BAJO/MEDIO/ALTO, for measures tied to a security dimension) or system
category (BÁSICA/MEDIA/ALTA, for the rest) at which RD 311/2022 Anexo II requires the measure or the
refuerzo the check covers. The `ens_nivel` tag keeps the values `Básico`/`Medio`/`Alto` for both.

Control IDs follow RD 311/2022. Earlier versions used RD 3/2010 IDs; see the CHANGELOG for the
mapping from old to new tags.

## Optional operational modules (`modules/`)

Installed separately (`modules/<name>/install.sh`); see [`modules/README.md`](../modules/README.md).

| ENS Control | Description | Level | Module | Rule IDs | ISO 27001:2022 |
|-------------|-------------|-------|--------|----------|----------------|
| **op.acc.3** | Segregación de funciones | Básico | access-control (read-only dashboard users) | — (helper script) | 5.15, 5.18 |
| **op.acc.4** | Gestión de derechos de acceso | Básico | access-control (least-privilege users) | — (helper scripts) | 8.2 |
| **op.acc.5** | Autenticación (usuarios externos) | Básico | access-control (default-credentials audit) | 100240–100243 | 5.17 |
| **op.acc.6** | Autenticación (usuarios org.) | Básico/Medio | access-control (default-credentials audit) | 100240–100243 | 5.17, 8.5 |
| **op.exp.1** | Inventario de activos | Básico | software-changes | 100350–100365 | 5.9 |
| **op.exp.2** | Configuración de seguridad | Básico/Medio | software-changes | 100361, 100363 | 8.19 |
| **op.exp.4** | Mantenimiento y actualizaciones de seguridad | Básico | eol-software | 100370–100377 | 8.8 |
| **op.exp.5** | Gestión de cambios | Básico | software-changes | 100350–100365 | 8.19, 8.32 |

## Controls requiring manual evidence

The following ENS controls cannot be automatically audited by Wazuh and require manual documentation, evidence collection, or process review:

| ENS Control | Description | Notes |
|-------------|-------------|-------|
| org.1 | Política de seguridad | Document required |
| org.2 | Normativa de seguridad | Document required |
| org.3 | Procedimientos de seguridad | Document required |
| org.4 | Proceso de autorización | Process + records required |
| op.pl.1 | Análisis de riesgos | Risk assessment document |
| op.pl.2 | Arquitectura de seguridad | Architecture document |
| op.acc.5 | Autenticación (usuarios externos) | MFA/PKI configuration review |
| op.cont.1 | Análisis de impacto | BIA document |
| op.cont.2 | Plan de continuidad | BCP document |
| op.cont.3 | Pruebas periódicas | Test records |
| op.ext.1 | Contratación y SLAs | Contract review |
| mp.if.1–7 | Protección de instalaciones | Physical audit |
| mp.per.1–5 | Gestión del personal | HR process review |
| mp.si.1–5 | Protección de soportes | Physical media audit |
| mp.info.1 | Datos de carácter personal | RGPD/DPO review |
| mp.info.3 | Firma electrónica | PKI review |
| mp.info.4 | Sellos de tiempo | Timestamp service review |

## Level filter reference

To filter checks by ENS compliance level in OpenSearch, query the `ens-sca-checks`
index (populated by `tools/sync_sca_to_opensearch.py` — see README Phase 2):

- **Básico**: `ens.check.compliance.ens_nivel: "Básico"`
- **Medio**: `ens.check.compliance.ens_nivel: "Medio" OR "Básico"`
- **Alto**: all checks (Básico + Medio + Alto)

> **Do not filter on `data.sca.check.compliance.*` in `wazuh-alerts-*`.** Wazuh
> only writes an individual check event there on the first scan and on a
> pass/fail state change — never a full snapshot — so those fields return
> sparse, incomplete results. Only `data.sca.type: summary` (score/passed/failed
> per policy) is reliably available in `wazuh-alerts-*`; per-control detail
> requires the `ens-sca-checks` index. See [`iso27001_mapping.md`](iso27001_mapping.md#filtering-by-iso-27001-in-opensearch).

For detection alerts (`wazuh-alerts-*` is fine here), filter by rule ID: stock Wazuh alerts
carry no ENS group, because re-tagging them would replace the original alert. The per-control
queries are generated from the map:

```bash
python3 tools/ens_rule_map.py --list      # control → rule IDs
```

e.g. op.acc.6: `rule.id: (5503 or 5702 or 5710 or 5715 or 5716 or 5752 or 5753 or 5759 or 5760 or 40111 or 100302)`.
Only the additive ENS rules (100233, 100234, 100302, 100340) carry `ENS_*` / `ISO27001_*` groups.
