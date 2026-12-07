#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
Compares wazuh-logtest results of a stock Wazuh ruleset (baseline) with the
same ruleset plus rules/ens_detection_rules.xml (ens). Fails if the ENS rules
change what Wazuh would have reported, except for the cases declared in
cases.json as an intended ENS detection.

  expect "same"                       → every repetition must fire the same rule
                                         ID at the same level as stock Wazuh
                                         (visibility, frequency rules, active
                                         responses and dashboards unchanged).
  expect {"ens": X, "parent": P}      → stock Wazuh fires P; with the ENS rules
                                         X fires instead, at a level >= P, and
                                         keeps all of P's groups and MITRE IDs.

Usage: compare.py cases.json baseline.json ens.json
"""
import json
import sys


def fmt(r):
    if not r or not r.get("id"):
        return "(no rule)"
    return f"{r['id']} L{r['level']} {r.get('description', '')[:60]}"


def main():
    cases = json.load(open(sys.argv[1], encoding="utf-8"))
    base = json.load(open(sys.argv[2], encoding="utf-8"))
    ens = json.load(open(sys.argv[3], encoding="utf-8"))
    problems = []
    for case in cases:
        name, exp = case["name"], case.get("expect", "same")
        b, e = base[name], ens[name]
        print(f"\n## {name}")
        print(f"   stock: {fmt(b[-1])}")
        print(f"   ENS  : {fmt(e[-1])}")
        if exp == "same":
            seq_b = [(r["id"], r["level"]) for r in b]
            seq_e = [(r["id"], r["level"]) for r in e]
            if seq_b != seq_e:
                diff = [f"#{i + 1}: {x[0]}/L{x[1]} -> {y[0]}/L{y[1]}"
                        for i, (x, y) in enumerate(zip(seq_b, seq_e)) if x != y]
                problems.append(f"{name}: ENS rules change Wazuh's result ({'; '.join(diff[:4])})")
                print("   ✗ changed:", "; ".join(diff[:4]))
            else:
                print("   ✓ unchanged" + (f" over {len(b)} events" if len(b) > 1 else ""))
            continue
        bl, el = b[-1], e[-1]
        errs = []
        if bl.get("id") != exp["parent"]:
            errs.append(f"stock Wazuh fires {bl.get('id')}, expected parent {exp['parent']} (case or Wazuh changed)")
        if el.get("id") != exp["ens"]:
            errs.append(f"expected ENS rule {exp['ens']}, got {el.get('id')}")
        else:
            if (el.get("level") or 0) < (bl.get("level") or 0):
                errs.append(f"level drops from {bl.get('level')} to {el.get('level')}")
            lost_g = sorted(set(bl.get("groups", [])) - set(el.get("groups", [])))
            lost_m = sorted(set(bl.get("mitre", [])) - set(el.get("mitre", [])))
            if lost_g:
                errs.append(f"loses parent groups {lost_g}")
            if lost_m:
                errs.append(f"loses parent MITRE IDs {lost_m}")
        if errs:
            problems.append(f"{name}: " + "; ".join(errs))
            print("   ✗", "; ".join(errs))
        else:
            print(f"   ✓ ENS rule {exp['ens']} replaces {exp['parent']} keeping its groups and MITRE IDs")
    print("\n" + "=" * 70)
    if problems:
        print(f"{len(problems)} problem(s):")
        for p in problems:
            print(" -", p)
        sys.exit(1)
    print(f"OK: {len(cases)} cases, no loss of Wazuh visibility")


if __name__ == "__main__":
    main()
