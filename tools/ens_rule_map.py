#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Keeps the ENS mapping of Wazuh rule IDs (rules/ens_rule_map.json) consistent
with the ENS rules and the dashboard.

Stock Wazuh alerts are not re-tagged by child rules (that would replace the
original alert), so the dashboard finds ENS-relevant alerts by rule.id. This
tool writes those rule.id queries into dashboards/ens_dashboard.ndjson from
the map, and checks that everything agrees.

Usage:
  python3 tools/ens_rule_map.py --check              # map, ENS rules and dashboard agree (CI)
  python3 tools/ens_rule_map.py --write              # rewrite the dashboard queries from the map
  python3 tools/ens_rule_map.py --check --ruleset DIR
        # also check every mapped stock rule exists in a Wazuh ruleset/rules
        # directory with the same level and description (run_ruleset_tests.sh)
  python3 tools/ens_rule_map.py --list               # print the mapping as a table
"""
import argparse
import glob
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP_FILE = os.path.join(REPO, "rules", "ens_rule_map.json")
RULES_FILE = os.path.join(REPO, "rules", "ens_detection_rules.xml")
DASHBOARD = os.path.join(REPO, "dashboards", "ens_dashboard.ndjson")

RE_ID = re.compile(r"^\d{3,6}$")
RE_ENS = re.compile(r"^(org|op|mp)\.[a-z]+\.\d+$")
RE_ISO = re.compile(r"^[5-8]\.\d+$")
VIZ_TIMELINE = "ens-viz-alerts-timeline"
VIZ_BY_CONTROL = "ens-viz-alerts-by-family"
DASHBOARD_ID = "ens-wazuh-dashboard"


def load_map():
    with open(MAP_FILE, encoding="utf-8") as f:
        data = json.load(f)
    return data["rules"]


def ens_order(ctrl):
    fam, sub, n = ctrl.split(".")
    return ({"org": 0, "op": 1, "mp": 2}[fam], sub, int(n))


def rule_query(ids):
    return "rule.id: (" + " or ".join(sorted(ids, key=int)) + ")"


def ids_by_control(entries):
    out = {}
    for e in entries:
        for c in e["ens"]:
            out.setdefault(c, set()).add(e["id"])
    return {c: out[c] for c in sorted(out, key=ens_order)}


def read_ens_rules():
    """id → set of ENS controls, from the ENS_<control> groups in the rules file."""
    with open(RULES_FILE, encoding="utf-8") as f:
        text = f.read()
    root = ET.fromstring("<root>" + re.sub(r"<!--.*?-->", "", text, flags=re.S) + "</root>")
    out = {}
    for rule in root.iter("rule"):
        groups = ",".join(g.text or "" for g in rule.findall("group"))
        out[rule.get("id")] = {g[4:] for g in groups.split(",") if g.startswith("ENS_")}
    return out


def check_map(entries):
    errs, seen = [], set()
    for e in entries:
        rid = e.get("id", "")
        if not RE_ID.match(rid):
            errs.append(f"bad rule id {rid!r}")
        if rid in seen:
            errs.append(f"rule {rid} mapped twice")
        seen.add(rid)
        if e.get("source") not in ("wazuh", "ens"):
            errs.append(f"{rid}: source must be 'wazuh' or 'ens'")
        if not e.get("ens") or not all(RE_ENS.match(c) for c in e["ens"]):
            errs.append(f"{rid}: invalid ENS controls {e.get('ens')}")
        if not all(RE_ISO.match(c) for c in e.get("iso27001", [])):
            errs.append(f"{rid}: invalid ISO 27001 controls {e.get('iso27001')}")
        if e.get("source") == "wazuh" and int(rid) >= 100000:
            errs.append(f"{rid}: IDs >= 100000 are local rules, use source 'ens'")
    ens_rules = read_ens_rules()
    mapped_ens = {e["id"]: set(e["ens"]) for e in entries if e.get("source") == "ens"}
    for rid, ctrls in ens_rules.items():
        if rid not in mapped_ens:
            errs.append(f"rule {rid} in {os.path.relpath(RULES_FILE, REPO)} is not in the map")
        elif ctrls != mapped_ens[rid]:
            errs.append(f"rule {rid}: ENS groups {sorted(ctrls)} != map {sorted(mapped_ens[rid])}")
    for rid in mapped_ens:
        if rid not in ens_rules:
            errs.append(f"map entry {rid} (source ens) has no rule in {os.path.relpath(RULES_FILE, REPO)}")
    return errs


def check_ruleset(entries, ruleset_dir):
    """Every stock rule in the map must exist in that Wazuh ruleset, same level/description."""
    stock = {}
    for path in glob.glob(os.path.join(ruleset_dir, "*.xml")):
        with open(path, encoding="utf-8", errors="replace") as f:
            text = re.sub(r"<!--.*?-->", "", f.read(), flags=re.S)
        for m in re.finditer(r'<rule\s+([^>]*)>(.*?)</rule>', text, re.S):
            rid = re.search(r'id="(\d+)"', m.group(1))
            lvl = re.search(r'level="(\d+)"', m.group(1))
            # Some rules split the description in several tags (e.g. 40112); Wazuh joins them
            desc = "".join(re.findall(r"<description>(.*?)</description>", m.group(2), re.S))
            if rid:
                stock[rid.group(1)] = (int(lvl.group(1)) if lvl else None, " ".join(desc.split()))
    if not stock:
        return [f"no rules found in {ruleset_dir}"]
    errs = []
    for e in entries:
        if e["source"] != "wazuh":
            continue
        got = stock.get(e["id"])
        if not got:
            errs.append(f"{e['id']}: not in the Wazuh ruleset")
            continue
        if e.get("level") is not None and got[0] != e["level"]:
            errs.append(f"{e['id']}: level {got[0]} in Wazuh, {e['level']} in the map")
        if e.get("description") and got[1] != " ".join(e["description"].split()):
            errs.append(f"{e['id']}: description in Wazuh is {got[1]!r}")
    return errs


def build_dashboard(entries, lines):
    """Return the dashboard ndjson lines with the rule.id queries from the map."""
    all_ids = {e["id"] for e in entries}
    by_ctrl = ids_by_control(entries)
    out = []
    for line in lines:
        if not line.strip():
            out.append(line)
            continue
        obj = json.loads(line)
        attrs = obj.get("attributes", {})
        meta = attrs.get("kibanaSavedObjectMeta", {})
        if obj.get("id") in (VIZ_TIMELINE, VIZ_BY_CONTROL):
            src = json.loads(meta["searchSourceJSON"])
            src["query"] = {"query": rule_query(all_ids), "language": "kuery"}
            meta["searchSourceJSON"] = json.dumps(src, ensure_ascii=False)
        if obj.get("id") == VIZ_BY_CONTROL:
            vis = json.loads(attrs["visState"])
            vis["title"] = attrs["title"] = "ENS — Alerts by Control"
            vis["aggs"] = [a for a in vis["aggs"] if a["schema"] != "segment"] + [{
                "id": "2", "enabled": True, "type": "filters", "schema": "segment",
                "params": {"filters": [{"input": {"query": rule_query(ids), "language": "kuery"},
                                        "label": ctrl} for ctrl, ids in by_ctrl.items()]},
            }]
            attrs["visState"] = json.dumps(vis, ensure_ascii=False)
        if obj.get("id") == DASHBOARD_ID:
            src = json.loads(meta["searchSourceJSON"])
            for flt in src.get("filter", []):
                should = flt.get("query", {}).get("bool", {}).get("should")
                if should is None:
                    continue
                should[:] = [c for c in should
                             if not ("wildcard" in c and "rule.groups" in c["wildcard"])
                             and not ("terms" in c and "rule.id" in c["terms"])]
                should.append({"terms": {"rule.id": sorted(all_ids, key=int)}})
            meta["searchSourceJSON"] = json.dumps(src, ensure_ascii=False)
            attrs["description"] = re.sub(
                r"detection alerts tagged with ENS controls",
                "detection alerts mapped to ENS controls by rule.id (rules/ens_rule_map.json)",
                attrs.get("description", ""))
        out.append(json.dumps(obj, ensure_ascii=False) + "\n")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="validate map, ENS rules and dashboard")
    ap.add_argument("--write", action="store_true", help="rewrite dashboard queries from the map")
    ap.add_argument("--ruleset", help="Wazuh ruleset/rules directory to check stock rule IDs against")
    ap.add_argument("--list", action="store_true", help="print the mapping")
    args = ap.parse_args()
    entries = load_map()

    if args.list:
        for ctrl, ids in ids_by_control(entries).items():
            print(f"{ctrl:10} {', '.join(sorted(ids, key=int))}")
        return 0

    errs = check_map(entries)
    if args.ruleset:
        errs += check_ruleset(entries, args.ruleset)
    with open(DASHBOARD, encoding="utf-8") as f:
        lines = f.readlines()
    new = build_dashboard(entries, lines)
    if args.write and not errs:
        with open(DASHBOARD, "w", encoding="utf-8") as f:
            f.writelines(new)
        print(f"updated {os.path.relpath(DASHBOARD, REPO)}")
    elif new != lines:
        errs.append(f"{os.path.relpath(DASHBOARD, REPO)} is out of date: run tools/ens_rule_map.py --write")
    if errs:
        for e in errs:
            print("ERROR:", e, file=sys.stderr)
        return 1
    print(f"OK: {len(entries)} rule IDs mapped to {len(ids_by_control(entries))} ENS controls")
    return 0


if __name__ == "__main__":
    sys.exit(main())
