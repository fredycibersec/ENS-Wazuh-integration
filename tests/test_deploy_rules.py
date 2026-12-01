# SPDX-License-Identifier: GPL-2.0-or-later
"""Unit tests for tools/deploy_rules.py against a fake, empty indexer (no network).

Run: python3 -m unittest discover -s tests -v
"""
import contextlib
import io
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))

import deploy_rules  # noqa: E402


class EmptyIndexer:
    """A fresh indexer: every search finds nothing, and plan mode must not write."""
    dry_run = False

    def request(self, method, path, body=None, *, write=True):
        if write:
            raise AssertionError(f"plan mode must not write: {method} {path}")
        return {"hits": {"hits": []}}

    def search(self, index, query, size=10):
        return []


PLAN = types.SimpleNamespace(apply=False, integration_id=None, adopt=False)


def load_rules(rules_dir):
    rules = [deploy_rules.RuleFile(f) for f in sorted(Path(rules_dir).glob("ens-*.yml"))]
    return [r for r in rules if r.enabled]


class FreshInstallTest(unittest.TestCase):
    """The rules as committed must deploy on an indexer that has never seen them."""

    def setUp(self):
        quiet = contextlib.redirect_stdout(io.StringIO())  # deploy_rules prints its plan
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        shutil.copytree(REPO / "rules", self.tmp / "rules")
        self.rules = load_rules(self.tmp / "rules")

    def test_shipped_rules_have_no_state(self):
        for r in self.rules:
            with self.subTest(rule=r.path.name):
                self.assertEqual(set(r.state.values()), {""})

    def test_plan_creates_integration_and_every_enabled_rule(self):
        integration_id, new = deploy_rules.ensure_integration(EmptyIndexer(), self.rules, PLAN)
        self.assertTrue(new)
        added, updated = deploy_rules.upsert_rules(EmptyIndexer(), self.rules, integration_id, PLAN)
        self.assertEqual(len(added), len(self.rules))
        self.assertEqual(updated, [])

    def test_plan_does_not_touch_rule_files(self):
        before = {p.name: p.read_bytes() for p in (self.tmp / "rules").glob("*.yml")}
        integration_id, _ = deploy_rules.ensure_integration(EmptyIndexer(), self.rules, PLAN)
        deploy_rules.upsert_rules(EmptyIndexer(), self.rules, integration_id, PLAN)
        after = {p.name: p.read_bytes() for p in (self.tmp / "rules").glob("*.yml")}
        self.assertEqual(before, after)

    def test_foreign_state_breaks_a_fresh_install(self):
        """Why the state lines must ship empty: IDs from another indexer stop the deploy."""
        path = self.rules[0].path
        text = path.read_text(encoding="utf-8")
        text = text.replace('document_id: ""', 'document_id: "adf55b37-5802-4b4d-a45b-7ab1414903c0"', 1)
        text = text.replace('integration_id: ""', 'integration_id: "3e365fa4-836b-48cc-b87f-8d86bbf4c317"', 1)
        path.write_text(text, encoding="utf-8")
        rules = load_rules(self.tmp / "rules")
        integration_id, new = deploy_rules.ensure_integration(EmptyIndexer(), rules, PLAN)
        self.assertFalse(new)
        self.assertEqual(integration_id, "3e365fa4-836b-48cc-b87f-8d86bbf4c317")
        with self.assertRaisesRegex(deploy_rules.DeployError, "no draft copy"):
            deploy_rules.upsert_rules(EmptyIndexer(), rules, integration_id, PLAN)


if __name__ == "__main__":
    unittest.main()
