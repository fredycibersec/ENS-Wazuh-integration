# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tests/validate_sca.py.

Run: python3 -m unittest discover -s tests -v
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tests"))

import validate_sca  # noqa: E402

STATE_LINES = ("document_id", "integration_id", "space", "detector", "sa_native_id")


def windows_policy(rule):
    return {
        "policy": {"id": "ens_windows", "file": "ens_windows.yml", "name": "x", "description": "x"},
        "requirements": {"name": "Windows", "condition": "all", "rules": [
            r"r:HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion -> ProductName -> r:Windows"]},
        "checks": [{
            "id": 39999, "name": "Test check [op.exp.2] [Básico]", "description": "x",
            "references": ["ens:op.exp.2", "ens-level:basico"], "compliance": {"nis2": ["21.2.e"]},
            "condition": "any", "rules": [rule],
        }],
    }


def linux_policy(rule):
    data = windows_policy(rule)
    data["policy"].update(id="ens_linux", file="ens_linux.yml")
    data["requirements"]["rules"] = ["f:/proc/sys/kernel/ostype -> r:Linux"]
    return data


def run_validate(name, data):
    errors, warnings = [], []
    validate_sca.validate(name, data, {}, errors, warnings)
    return errors


class ShippedFilesTest(unittest.TestCase):
    def test_repository_policies_and_rules_pass(self):
        self.assertEqual(validate_sca.main([]), 0)


class RuleStateTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        (self.root / "rules").mkdir()
        self.addCleanup(shutil.rmtree, self.root)

    def write_rule(self, **state):
        values = {k: state.get(k, "") for k in STATE_LINES}
        text = "".join(f'{k}: "{v}"\n' for k, v in values.items())
        text += 'detector_index: "wazuh-events-v5-system-activity"\nenabled: true\n'
        (self.root / "rules" / "ens-test.yml").write_text(text, encoding="utf-8")

    def test_empty_state_passes(self):
        self.write_rule()
        errors = []
        self.assertEqual(validate_sca.check_rule_state(str(self.root), errors), 1)
        self.assertEqual(errors, [])

    def test_each_filled_state_line_is_an_error(self):
        for key in STATE_LINES:
            with self.subTest(key=key):
                self.write_rule(**{key: "3e365fa4-836b-48cc-b87f-8d86bbf4c317"})
                errors = []
                validate_sca.check_rule_state(str(self.root), errors)
                self.assertEqual(len(errors), 1)
                self.assertIn(f"deployment state committed ({key}:", errors[0])

    def test_missing_state_line_is_an_error(self):
        (self.root / "rules" / "ens-test.yml").write_text('document_id: ""\n', encoding="utf-8")
        errors = []
        validate_sca.check_rule_state(str(self.root), errors)
        self.assertEqual(len(errors), len(STATE_LINES) - 1)

    def test_keys_match_deploy_rules(self):
        sys.path.insert(0, str(REPO / "tools"))
        import deploy_rules
        self.assertEqual(tuple(validate_sca.RULE_STATE_KEYS), tuple(deploy_rules.STATE_KEYS))


class WindowsCommandAnchorTest(unittest.TestCase):
    CMD = 'c:powershell -NoProfile -Command "(Get-SmbServerConfiguration).EnableSMB1Protocol"'

    def test_bare_dollar_rejected_on_windows(self):
        errors = run_validate("ens_windows.yml", windows_policy(self.CMD + r" -> r:^False$"))
        self.assertEqual(len(errors), 1)
        self.assertIn("bare '$'", errors[0])

    def test_negated_and_compound_patterns_checked(self):
        for pattern in (r"r:^x && r:^False$", r"!r:^False$"):
            with self.subTest(pattern=pattern):
                errors = run_validate("ens_windows.yml", windows_policy(f"{self.CMD} -> {pattern}"))
                self.assertTrue(any("bare '$'" in e for e in errors), errors)

    def test_whitespace_tolerant_anchor_accepted(self):
        for pattern in (r"r:^False\s*$", r"r:^False\s+$", r"r:^False", r"n:Length = (\d+) compare >= 12"):
            with self.subTest(pattern=pattern):
                self.assertEqual(run_validate("ens_windows.yml", windows_policy(f"{self.CMD} -> {pattern}")), [])

    def test_registry_rules_not_affected(self):
        rule = r"r:HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters -> SMB1 -> r:^0$"
        self.assertEqual(run_validate("ens_windows.yml", windows_policy(rule)), [])

    def test_linux_policies_not_affected(self):
        self.assertEqual(run_validate("ens_linux.yml", linux_policy(r"c:systemctl is-active x -> r:^active$")), [])


if __name__ == "__main__":
    unittest.main()
