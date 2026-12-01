# SPDX-License-Identifier: GPL-2.0-or-later
"""Behaviour tests for SCA check patterns, on real command output.

The matcher copies how the Wazuh 5.0 agent evaluates a command rule
(sca_policy_check.cpp CommandRuleEvaluator + sca_utils.cpp PatternMatches):
trailing '\\n' trimmed, output split on '\\n' only, each line must satisfy every
' && ' minterm, regexes compiled MULTILINE | CASELESS with PCRE2's default LF
newline. Windows output keeps its '\\r' because wm_exec reads the pipe raw.
Python's `re` treats '$' and '\\r' the same way PCRE2 does here.

Run: python3 -m unittest discover -s tests -v
"""
import re
import unittest
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent


def load_checks(policy):
    data = yaml.safe_load((REPO / "sca" / policy).read_text(encoding="utf-8"))
    return {c["id"]: c for c in data["checks"]}


LINUX = load_checks("ens_linux.yml")
WINDOWS = load_checks("ens_windows.yml")


def command_rules(check):
    """[(command, pattern)] for the check's c: rules."""
    out = []
    for rule in check["rules"]:
        if rule.startswith("c:"):
            cmd, pattern = rule[2:].split(" -> ", 1)
            out.append((cmd, pattern))
    return out


def agent_matches(output: bytes, pattern: str) -> bool:
    text = output.decode().rstrip("\n")
    minterms = []
    for m in pattern.split(" && "):
        negated = m.startswith("!")
        m = m[1:] if negated else m
        assert m.startswith("r:"), f"only r: minterms are emulated: {m!r}"
        minterms.append((negated, re.compile(m[2:], re.M | re.I)))
    for line in text.split("\n"):
        if all(bool(rx.search(line)) != negated for negated, rx in minterms):
            return True
    return False


# Real output, captured 2026-12-01.
WIN_FALSE = b"False\r\n"   # powershell -NoProfile -Command "(...).EnableSMB1Protocol", Windows 11 Pro
WIN_TRUE = b"True\r\n"
DEBIAN13_SSHD_T = (  # `sshd -T | grep -E "^(macs|kexalgorithms) "` on Debian 13, stock sshd_config
    b"macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
    b"hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
    b"hmac-sha2-256,hmac-sha2-512,hmac-sha1\n"
    b"kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,"
    b"curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,"
    b"ecdh-sha2-nistp521\n"
)
HARDENED_MACS = (b"macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
                 b"umac-128-etm@openssh.com,hmac-sha2-512,hmac-sha2-256\n")


class WindowsCommandOutputTest(unittest.TestCase):
    def test_31102_smbv1_disabled_passes_on_crlf_output(self):
        (_, pattern), = command_rules(WINDOWS[31102])
        self.assertTrue(agent_matches(WIN_FALSE, pattern))
        self.assertFalse(agent_matches(WIN_TRUE, pattern))

    def test_31100_defender_realtime_on_crlf_output(self):
        (_, pattern), = command_rules(WINDOWS[31100])
        self.assertTrue(agent_matches(WIN_TRUE, pattern))
        self.assertFalse(agent_matches(WIN_FALSE, pattern))

    def test_bare_dollar_would_never_match_crlf(self):
        """The bug fixed in 31100/31102: '^False$' misses 'False\\r'."""
        self.assertFalse(agent_matches(WIN_FALSE, "r:^False$"))

    def test_31102_does_not_pass_on_absent_registry_value(self):
        rules = WINDOWS[31102]["rules"]
        self.assertFalse(any(r.startswith("not r:") for r in rules), rules)
        self.assertEqual(WINDOWS[31102]["condition"], "any")


class SshAlgorithmTest(unittest.TestCase):
    def test_30301_flags_sha1_and_umac64_in_debian_defaults(self):
        (_, pattern), = command_rules(LINUX[30301])
        self.assertEqual(LINUX[30301]["condition"], "none")
        self.assertTrue(agent_matches(DEBIAN13_SSHD_T, pattern))  # found -> check fails

    def test_30301_each_sha1_mac_is_flagged(self):
        (_, pattern), = command_rules(LINUX[30301])
        for mac in (b"hmac-sha1", b"hmac-sha1-etm@openssh.com", b"hmac-sha1-96"):
            with self.subTest(mac=mac):
                self.assertTrue(agent_matches(b"macs hmac-sha2-256," + mac + b"\n", pattern))

    def test_30301_hardened_macs_pass(self):
        (_, pattern), = command_rules(LINUX[30301])
        self.assertFalse(agent_matches(HARDENED_MACS, pattern))

    def test_30035_debian_defaults_pass(self):
        (_, pattern), = command_rules(LINUX[30035])
        self.assertFalse(agent_matches(DEBIAN13_SSHD_T, pattern))


class LogForwardingTest(unittest.TestCase):
    def test_30131_does_not_count_the_wazuh_agent(self):
        self.assertFalse(any(r.startswith("p:") for r in LINUX[30131]["rules"]))

    def test_30131_rsyslog_forwarding_regex(self):
        rule = next(r for r in LINUX[30131]["rules"] if r.startswith("f:/etc/rsyslog.conf"))
        rx = re.compile(rule.split(" -> ", 1)[1][2:], re.M | re.I)
        cases = {"*.* @@collector:514": True, "*.* @10.0.0.5:514": True, "*.* @[2001:db8::1]:514": True,
                 'action(type="omfwd" target="x")': True, "# *.* @@collector:514": False,
                 "*.* /var/log/messages": False}
        for line, want in cases.items():
            with self.subTest(line=line):
                self.assertEqual(bool(rx.search(line)), want)


if __name__ == "__main__":
    unittest.main()
