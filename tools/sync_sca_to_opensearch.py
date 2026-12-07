#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
ENS SCA → OpenSearch bridge
Polls the Wazuh API for ENS SCA check results and indexes them into
a custom OpenSearch index (ens-sca-checks) for rich dashboard visualization.

Credentials are loaded automatically from wazuh-install-files.tar if found
in common locations (/root, /home/*, /tmp, /var/tmp). You can also set them
via environment variables (env vars take priority over the tar):

    export WAZUH_USER=wazuh-wui   # default
    export WAZUH_PASS=<password>
    export OS_USER=admin           # default
    export OS_PASS=<password>

Optional overrides (defaults shown):
    export WAZUH_HOST=https://localhost:55000
    export OS_HOST=<first host in /etc/filebeat/filebeat.yml, else https://127.0.0.1:9200>
    export OS_INDEX=ens-sca-checks
    export ENS_POLICIES=ens_linux,ens_windows

TLS is verified (see "TLS" below and README):
    export WAZUH_CA=<CA bundle>   # verify the Wazuh API against a CA instead of
                                  # pinning its local certificate
    export WAZUH_CERT=<file>      # API certificate to pin (default: from api.yaml)
    export OS_CA=<CA bundle>      # default: Wazuh root CA
                                  # (/etc/wazuh-indexer/certs or /etc/filebeat/certs)
    export ENS_TLS_INSECURE=1     # same as --insecure: skip verification

Usage:
    python3 tools/sync_sca_to_opensearch.py [--dry-run] [--diagnose] [--include-manager]
                                            [--show-tls] [--check-connection] [--insecure]
"""

import glob
import hashlib
import os
import re
import ssl
import sys
import json
import logging
import argparse
import tarfile
from datetime import datetime, timezone

try:
    import requests
    from requests.adapters import HTTPAdapter
except ImportError:
    sys.exit("Missing dependency: pip install requests")

# ── Credential auto-detection from wazuh-install-files.tar ────────────────────

# Base dirs to search — same set as install_sync.sh uses with find -maxdepth 2
_TAR_BASE_DIRS = ["/root", "/home", "/tmp", "/var/tmp"]
TAR_INTERNAL_PATHS = [
    "wazuh-install-files/wazuh-passwords.txt",
    "wazuh-passwords.txt",
]


def _read_passwords_from_tar(tar_path):
    """Return the text content of wazuh-passwords.txt inside the tar, or None."""
    try:
        with tarfile.open(tar_path, "r:*") as tf:
            for internal in TAR_INTERNAL_PATHS:
                try:
                    member = tf.getmember(internal)
                    return tf.extractfile(member).read().decode("utf-8", errors="replace")
                except KeyError:
                    continue
    except Exception:
        pass
    return None


def _extract_password(content, username):
    """
    Parse a password for *username* from wazuh-passwords.txt.

    Handles Wazuh 4.x installer formats line by line:
      api_username: 'X'  →  api_password: 'Y'
      username: "X"      →  password: "Y"
      username: X        →  password: Y
    """
    lines = content.splitlines()
    user_keys = ("api_username:", "username:")
    pass_keys = ("api_password:", "password:")

    for i, line in enumerate(lines):
        stripped = line.strip()
        # Find lines that declare this username
        for ukey in user_keys:
            if not stripped.startswith(ukey):
                continue
            value = stripped[len(ukey):].strip().strip("\"'")
            if value != username:
                continue
            # Found the username line — look for the password within the next 3 lines
            for j in range(i + 1, min(i + 4, len(lines))):
                pline = lines[j].strip()
                for pkey in pass_keys:
                    if pline.startswith(pkey):
                        return pline[len(pkey):].strip().strip("\"'")

    return None


def _find_tar():
    # Mirror bash: find <dir> -maxdepth 2 -name wazuh-install-files.tar
    # Glob patterns cover depth 0 (dir itself) and depth 1 (one subdir)
    for base in _TAR_BASE_DIRS:
        for pattern in (
            os.path.join(base, "wazuh-install-files.tar"),
            os.path.join(base, "*", "wazuh-install-files.tar"),
        ):
            matches = glob.glob(pattern)
            if matches:
                return matches[0]
    return None


def load_credentials_from_tar():
    """
    Try to read WAZUH_PASS and OS_PASS from wazuh-install-files.tar.
    Returns a dict with the keys found; missing keys are absent.
    """
    tar_path = _find_tar()
    if not tar_path:
        return {}

    # File found — check we can actually read it
    if not os.access(tar_path, os.R_OK):
        log.warning("Found %s but cannot read it (permission denied)", tar_path)
        log.warning("Run the script as root:  sudo python3 %s", sys.argv[0])
        return {}

    content = _read_passwords_from_tar(tar_path)
    if not content:
        log.warning("Found %s but could not extract wazuh-passwords.txt from it", tar_path)
        return {}

    log.info("Reading credentials from %s", tar_path)
    creds = {}

    # Try wazuh-wui first (standard API UI user), fall back to wazuh
    for api_user in ("wazuh-wui", "wazuh"):
        wazuh_pass = _extract_password(content, api_user)
        if wazuh_pass:
            creds["WAZUH_PASS"] = wazuh_pass
            creds["WAZUH_USER"] = api_user
            log.info("  Wazuh API user: %s, password read from the tar", api_user)
            break
    else:
        log.warning("  Wazuh API password: not found in tar — set WAZUH_PASS env var")

    admin_pass = _extract_password(content, "admin")
    if admin_pass:
        creds["OS_PASS"] = admin_pass
        log.info("  OpenSearch admin password read from the tar")
    else:
        log.warning("  OpenSearch admin password: not found in tar — set OS_PASS env var")

    return creds


# ── Configuration ──────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger("ens-sync")

# Warn early if not root — the install tar is typically owned by root (700)
if os.geteuid() != 0 and not any(os.getenv(v) for v in ("WAZUH_PASS", "OS_PASS")):
    log.warning("Not running as root — wazuh-install-files.tar may not be readable")
    log.warning("Run with:  sudo python3 %s", sys.argv[0])
    log.warning("Or set credentials manually:  export WAZUH_PASS=xxx OS_PASS=xxx")

# Load from tar first, then let env vars override
_tar_creds = load_credentials_from_tar()

WAZUH_HOST   = os.getenv("WAZUH_HOST",   "https://localhost:55000")
WAZUH_USER   = os.getenv("WAZUH_USER",   _tar_creds.get("WAZUH_USER", "wazuh-wui"))
WAZUH_PASS   = os.getenv("WAZUH_PASS",   _tar_creds.get("WAZUH_PASS", ""))
OS_HOST      = None   # resolved in tls_config(): OS_HOST, filebeat.yml or https://127.0.0.1:9200
OS_USER      = os.getenv("OS_USER",      "admin")
OS_PASS      = os.getenv("OS_PASS",      _tar_creds.get("OS_PASS", ""))
OS_INDEX     = os.getenv("OS_INDEX",     "ens-sca-checks")
ENS_POLICIES = os.getenv("ENS_POLICIES", "ens_linux,ens_windows").split(",")

log = logging.getLogger("ens-sync")

# ── TLS ────────────────────────────────────────────────────────────────────────
#
# Wazuh API (55000): by default a self-signed certificate that Wazuh creates
# once (CN wazuh.com, SAN localhost) and never renews, valid one year. It is
# verified by pinning: the certificate the API presents must be identical
# (SHA-256) to the API's own certificate file on this host. That keeps working
# after it expires and needs no hostname match, and still rejects any other
# certificate. Set WAZUH_CA to verify a CA-signed API certificate instead
# (e.g. a remote API, or one you replaced).
#
# Indexer (9200): signed by Wazuh's root CA for the IPs/names in config.yml.
# Verified against that CA (chain, expiry and hostname). Wazuh's root CA has no
# keyUsage extension, which Python >= 3.13 rejects in its strict X.509 mode, so
# only that strict flag is relaxed. The certificate has no "localhost" name, so
# the default host comes from filebeat.yml, which reaches the indexer with the
# same CA, or 127.0.0.1 (all-in-one installs).
#
# --insecure / ENS_TLS_INSECURE=1 turns verification off, with a warning.

API_CONFIG = "/var/ossec/api/configuration/api.yaml"
API_SSL_DIR = "/var/ossec/api/configuration/ssl"
INDEXER_CA_PATHS = ("/etc/wazuh-indexer/certs/root-ca.pem", "/etc/filebeat/certs/root-ca.pem")
FILEBEAT_YML = "/etc/filebeat/filebeat.yml"
DEFAULT_OS_HOST = "https://127.0.0.1:9200"


class CAAdapter(HTTPAdapter):
    """Verifies chain, expiry and hostname against cafile (strict X.509 mode off)."""

    def __init__(self, cafile, **kw):
        self.ctx = ssl.create_default_context(cafile=cafile)
        self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
        super().__init__(**kw)

    def init_poolmanager(self, *args, **kw):
        kw["ssl_context"] = self.ctx
        return super().init_poolmanager(*args, **kw)


class PinAdapter(HTTPAdapter):
    """Accepts only the server certificate with this SHA-256 fingerprint."""

    def __init__(self, fingerprint, **kw):
        self.fingerprint = fingerprint
        super().__init__(**kw)

    def init_poolmanager(self, *args, **kw):
        kw["assert_fingerprint"] = self.fingerprint
        return super().init_poolmanager(*args, **kw)

    def send(self, request, **kw):
        # Chain validation is replaced by the fingerprint check above, which
        # urllib3 still enforces on every connection of this pool.
        kw["verify"] = False
        return super().send(request, **kw)


def api_cert_path():
    """API certificate from api.yaml (https: cert:), like Wazuh resolves it."""
    if os.getenv("WAZUH_CERT"):
        return os.getenv("WAZUH_CERT")
    cert, in_https = "server.crt", False
    try:
        with open(API_CONFIG, encoding="utf-8") as f:
            for line in f:
                text = line.split("#", 1)[0].rstrip()
                if not text.strip():
                    continue
                if not line[0].isspace():
                    in_https = text.strip() == "https:"
                    continue
                m = re.match(r"""^\s+cert:\s*['"]?([^'"]+?)['"]?\s*$""", text)
                if in_https and m:
                    cert = m.group(1)
    except OSError:
        pass
    return cert if os.path.isabs(cert) else os.path.join(API_SSL_DIR, cert)


def filebeat_indexer_url():
    """First output.elasticsearch host in filebeat.yml, as an https URL."""
    try:
        with open(FILEBEAT_YML, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return None
    m = re.search(r"^[ \t]*(?:output\.elasticsearch\.)?hosts:[ \t]*(.*)$", text, re.M)
    if not m:
        return None
    rest = m.group(1).strip()
    if rest.startswith("["):
        hosts = re.findall(r"""['"]?([^'",\[\]\s]+)['"]?""", rest)
    else:
        tail = text[m.end():]
        hosts = re.findall(r"""^[ \t]*-[ \t]*['"]?([^'"\s]+)['"]?""", tail, re.M)[:1]
    if not hosts:
        return None
    host = hosts[0]
    return host if host.startswith(("http://", "https://")) else "https://" + host


def cert_fingerprint(path):
    with open(path, encoding="ascii") as f:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(f.read())).hexdigest()


def tls_config(insecure):
    """Resolve hosts and verification for both endpoints (no network access)."""
    os_ca = os.getenv("OS_CA") or next((p for p in INDEXER_CA_PATHS if os.path.isfile(p)), None)
    os_host = os.getenv("OS_HOST") or filebeat_indexer_url() or DEFAULT_OS_HOST
    cfg = {"insecure": insecure, "wazuh_host": WAZUH_HOST, "os_host": os_host.rstrip("/"),
           "wazuh_ca": os.getenv("WAZUH_CA"), "wazuh_cert": None, "os_ca": os_ca}
    if not cfg["wazuh_ca"]:
        cfg["wazuh_cert"] = api_cert_path()
    return cfg


def describe_tls(cfg):
    if cfg["insecure"]:
        return ["TLS verification: OFF (--insecure / ENS_TLS_INSECURE=1)"]
    api = (f"CA {cfg['wazuh_ca']}" if cfg["wazuh_ca"]
           else f"pinned to {cfg['wazuh_cert']}")
    return [f"Wazuh API {cfg['wazuh_host']}: {api}",
            f"Indexer   {cfg['os_host']}: CA {cfg['os_ca'] or '(none found)'}"]


def make_sessions(cfg):
    """requests sessions for the Wazuh API and the indexer. Exits with a clear
    message if a certificate needed for verification cannot be read."""
    wazuh, osearch = requests.Session(), requests.Session()
    if cfg["insecure"]:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.warning("TLS verification is OFF (--insecure): credentials could be intercepted")
        wazuh.verify = osearch.verify = False
        return wazuh, osearch
    if cfg["wazuh_ca"]:
        wazuh.mount("https://", CAAdapter(cfg["wazuh_ca"]))
    else:
        try:
            wazuh.mount("https://", PinAdapter(cert_fingerprint(cfg["wazuh_cert"])))
        except (OSError, ValueError) as exc:
            log.error("Cannot read the Wazuh API certificate %s to verify the API: %s",
                      cfg["wazuh_cert"], exc)
            log.error("Run as root on the manager, set WAZUH_CERT=<API certificate> or "
                      "WAZUH_CA=<CA bundle>, or use --insecure")
            sys.exit(2)
    if not cfg["os_ca"]:
        log.error("Wazuh root CA not found (%s); set OS_CA=<CA bundle> or use --insecure",
                  " / ".join(INDEXER_CA_PATHS))
        sys.exit(2)
    try:
        osearch.mount("https://", CAAdapter(cfg["os_ca"]))
    except (OSError, ssl.SSLError) as exc:
        log.error("Cannot load OS_CA %s: %s", cfg["os_ca"], exc)
        sys.exit(2)
    return wazuh, osearch


def explain_tls_error(exc, cfg):
    msg = str(exc)
    log.error("TLS verification failed: %s", msg[-300:])
    if "fingerprint" in msg.lower():
        log.error("The Wazuh API at %s is not presenting %s. If the API runs on another "
                  "host or uses a CA-signed certificate, set WAZUH_CA=<CA bundle> "
                  "(or WAZUH_CERT=<its certificate>).", cfg["wazuh_host"], cfg["wazuh_cert"])
    elif "hostname" in msg.lower() or "not valid for" in msg.lower():
        log.error("The host name in OS_HOST/WAZUH_HOST is not in the server certificate. Use the "
                  "IP or name from Wazuh's config.yml, e.g. OS_HOST=https://<indexer IP>:9200 "
                  "(see: openssl x509 -in <cert> -noout -ext subjectAltName).")
    else:
        log.error("Check OS_CA / WAZUH_CA, or use --insecure to skip verification.")


TLS = {}
WAZUH_S = OS_S = None

# ── Wazuh API helpers ──────────────────────────────────────────────────────────

def wazuh_token():
    r = WAZUH_S.post(
        f"{WAZUH_HOST}/security/user/authenticate",
        auth=(WAZUH_USER, WAZUH_PASS),
        timeout=10,
    )
    if r.status_code == 401:
        log.error("Wazuh API authentication failed (401 Unauthorized)")
        log.error("  Host: %s", WAZUH_HOST)
        log.error("  User: %s", WAZUH_USER)
        log.error("  Pass: %s", "(set)" if WAZUH_PASS else "(empty)")
        log.error("Override with:  export WAZUH_USER=<user>  export WAZUH_PASS=<password>")
        sys.exit(1)
    r.raise_for_status()
    return r.json()["data"]["token"]


def wazuh_get(token, path, params=None):
    """Fetch all items from a paginated Wazuh API endpoint."""
    headers = {"Authorization": f"Bearer {token}"}
    items, offset, limit = [], 0, 500
    while True:
        p = {"limit": limit, "offset": offset, **(params or {})}
        r = WAZUH_S.get(f"{WAZUH_HOST}{path}", headers=headers,
                        params=p, timeout=30)
        r.raise_for_status()
        body = r.json()
        if body.get("error", 0) != 0:
            raise RuntimeError(f"Wazuh API error on {path}: {body}")
        data  = body["data"]
        items.extend(data["affected_items"])
        if len(items) >= data["total_affected_items"]:
            break
        offset += limit
    return items


def get_active_agents(token, include_manager=False):
    agents = wazuh_get(token, "/agents", {"status": "active"})
    if not include_manager:
        agents = [a for a in agents if a["id"] != "000"]
    return agents


def get_sca_policies(token, agent_id):
    """Return the list of SCA policies available for an agent."""
    try:
        return wazuh_get(token, f"/sca/{agent_id}")
    except Exception as exc:
        log.warning("agent=%s — cannot fetch SCA policies: %s", agent_id, exc)
        return []


def get_sca_checks(token, agent_id, policy_id):
    try:
        return wazuh_get(token, f"/sca/{agent_id}/checks/{policy_id}")
    except Exception as exc:
        log.warning("agent=%s policy=%s — %s", agent_id, policy_id, exc)
        return []

# ── Document builder ───────────────────────────────────────────────────────────

def parse_compliance(raw):
    """Convert Wazuh API compliance list to a flat dict."""
    result = {}
    for item in raw or []:
        if isinstance(item, dict):
            if "key" in item and "value" in item:
                result[item["key"]] = item["value"]
            else:
                result.update(item)
    return result


def build_doc(agent, policy_id, check, ts):
    compliance = parse_compliance(check.get("compliance", []))
    return {
        "@timestamp": ts,
        "agent": {
            "id":       agent["id"],
            "name":     agent.get("name", agent["id"]),
            "ip":       agent.get("ip", ""),
            "os":       agent.get("os", {}).get("platform", ""),
            "version":  agent.get("version", ""),
        },
        "ens": {
            "policy_id": policy_id,
            "check": {
                "id":          check.get("id"),
                "title":       check.get("title", ""),
                "result":      check.get("result", ""),
                "description": check.get("description", ""),
                "rationale":   check.get("rationale", ""),
                "remediation": check.get("remediation", ""),
                "compliance":  compliance,
            },
        },
    }

# ── OpenSearch helpers ─────────────────────────────────────────────────────────

INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "agent": {
                "properties": {
                    "id":      {"type": "keyword"},
                    "name":    {"type": "keyword"},
                    "ip":      {"type": "keyword"},
                    "os":      {"type": "keyword"},
                    "version": {"type": "keyword"},
                }
            },
            "ens": {
                "properties": {
                    "policy_id": {"type": "keyword"},
                    "check": {
                        "properties": {
                            "id":          {"type": "integer"},
                            "title":       {"type": "keyword"},
                            "result":      {"type": "keyword"},
                            "description": {"type": "text"},
                            "rationale":   {"type": "text"},
                            "remediation": {"type": "text"},
                            "compliance": {
                                "properties": {
                                    "ens":        {"type": "keyword"},
                                    "ens_nivel":  {"type": "keyword"},
                                    "iso_27001":  {"type": "keyword"},
                                }
                            },
                        }
                    },
                }
            },
        }
    }
}


def ensure_index():
    r = OS_S.put(
        f"{OS_HOST}/{OS_INDEX}",
        auth=(OS_USER, OS_PASS),
        json=INDEX_MAPPING,
        timeout=10,
    )
    if r.status_code == 400 and "already_exists" in r.text:
        log.debug("Index %s already exists", OS_INDEX)
    elif r.status_code not in (200, 201):
        r.raise_for_status()
    else:
        log.info("Index %s created", OS_INDEX)


def bulk_index(docs):
    if not docs:
        return 0
    lines = []
    for doc_id, doc in docs:
        lines.append(json.dumps({"index": {"_index": OS_INDEX, "_id": doc_id}}))
        lines.append(json.dumps(doc, ensure_ascii=False))
    body = "\n".join(lines) + "\n"
    r = OS_S.post(
        f"{OS_HOST}/_bulk",
        auth=(OS_USER, OS_PASS),
        headers={"Content-Type": "application/x-ndjson"},
        params={"refresh": "wait_for"},   # so delete_stale() sees this run's documents
        data=body.encode("utf-8"),
        timeout=60,
    )
    r.raise_for_status()
    resp  = r.json()
    ok    = sum(1 for i in resp.get("items", []) if "error" not in i.get("index", {}))
    errs  = [i["index"]["error"] for i in resp.get("items", []) if "error" in i.get("index", {})]
    if errs:
        log.error("Bulk errors (first 3): %s", errs[:3])
    return ok


def delete_stale(synced, ts):
    """Remove documents of the (agent, policy) pairs refreshed in this run that
    were not rewritten by it: checks that no longer exist, e.g. after the check
    IDs were renumbered. Pairs whose fetch failed or returned nothing are left
    untouched, so an API hiccup never empties the index."""
    if not synced:
        return 0
    should = [{"bool": {"filter": [{"term": {"agent.id": aid}}, {"term": {"ens.policy_id": pid}}]}}
              for aid, pid in sorted(synced)]
    query = {"query": {"bool": {"filter": [{"range": {"@timestamp": {"lt": ts}}}],
                                "should": should, "minimum_should_match": 1}}}
    r = OS_S.post(f"{OS_HOST}/{OS_INDEX}/_delete_by_query",
                  auth=(OS_USER, OS_PASS), params={"conflicts": "proceed", "refresh": "true"},
                  json=query, timeout=60)
    r.raise_for_status()
    return r.json().get("deleted", 0)

# ── Main ───────────────────────────────────────────────────────────────────────

def check_env():
    missing = []
    if not WAZUH_PASS:
        missing.append("WAZUH_PASS")
    if not OS_PASS:
        missing.append("OS_PASS")
    if missing:
        log.error("Missing credentials: %s", ", ".join(missing))
        log.error("Options:")
        log.error("  1. Place wazuh-install-files.tar in /root, /home/*, /tmp, or /var/tmp")
        log.error("  2. Set env vars:  export %s=<password>", " ".join(missing))
        sys.exit(1)


def diagnose(token):
    """Print a detailed report to help identify why 0 documents are indexed."""
    print("\n── Diagnose ─────────────────────────────────────────────────────────")

    # All agents including manager
    all_agents = wazuh_get(token, "/agents", {"status": "active"})
    print(f"\nActive agents (including manager): {len(all_agents)}")
    for a in all_agents:
        print(f"  id={a['id']:>3}  name={a.get('name','?'):<24} "
              f"os={a.get('os',{}).get('platform','?'):<10} "
              f"version={a.get('version','?')}")

    agents_to_check = all_agents  # include 000 for diagnosis
    if not agents_to_check:
        print("\n  ✗ No active agents found — nothing to sync")
        return

    print(f"\nSearching for ENS policies: {ENS_POLICIES}")
    print("\nSCA policies available per agent:")
    found_any = False
    for agent in agents_to_check:
        aid  = agent["id"]
        name = agent.get("name", aid)
        policies = get_sca_policies(token, aid)
        if not policies:
            print(f"  agent={name} ({aid}) — no SCA policies found (scan not yet run?)")
            continue
        for p in policies:
            pid   = p.get("policy_id", "?")
            score = p.get("score", "?")
            total = p.get("total_checks", "?")
            match = "✔ MATCH" if pid in ENS_POLICIES else "  (not ENS)"
            print(f"  agent={name:<24} policy_id={pid:<20} score={score}  checks={total}  {match}")
            if pid in ENS_POLICIES:
                found_any = True

    if not found_any:
        print("\n  ✗ No ENS policies found on any agent.")
        print("    Possible causes:")
        print("    1. The first SCA scan has not completed yet — wait or force one:")
        print("       /var/ossec/bin/agent_control -r -u <agent_id>")
        print("    2. The ENS policy files are not installed on the manager:")
        print("       sudo bash install.sh")
        print("    3. The ossec.conf <sca> block does not reference the ENS policies:")
        print("       grep ens /var/ossec/etc/ossec.conf")
        print("    4. Agent 000 (manager) runs SCA but is excluded from normal sync.")
        print("       Re-run with --include-manager to also index manager checks.")
    else:
        print("\n  ✔ ENS policies found. If indexed=0, try --include-manager")
        print("    or check that the agent is active and has completed at least one scan.")

    print("─────────────────────────────────────────────────────────────────────\n")


def check_connection():
    """Authenticate to the Wazuh API and read the indexer health (used by install_sync.sh)."""
    wazuh_token()
    log.info("Wazuh API %s: authenticated", WAZUH_HOST)
    r = OS_S.get(f"{OS_HOST}/_cluster/health", auth=(OS_USER, OS_PASS), timeout=10)
    r.raise_for_status()
    log.info("Indexer %s: cluster status %s", OS_HOST, r.json().get("status", "?"))


def main(dry_run=False, diagnose_mode=False, include_manager=False, connection_only=False):
    check_env()

    if connection_only:
        check_connection()
        return

    token = wazuh_token()

    if diagnose_mode:
        diagnose(token)
        return

    log.info("Starting ENS SCA → OpenSearch sync (dry_run=%s)", dry_run)

    if not dry_run:
        ensure_index()

    agents = get_active_agents(token, include_manager=include_manager)
    log.info("Active agents: %d", len(agents))

    if not agents:
        log.warning("No active agents found. Run with --diagnose for details.")

    ts   = datetime.now(timezone.utc).isoformat()
    docs = []
    synced = set()
    for agent in agents:
        for policy_id in ENS_POLICIES:
            checks = get_sca_checks(token, agent["id"], policy_id)
            if not checks:
                continue
            synced.add((agent["id"], policy_id))
            for check in checks:
                doc    = build_doc(agent, policy_id, check, ts)
                doc_id = f"{agent['id']}_{policy_id}_{check['id']}"
                docs.append((doc_id, doc))
            log.info("agent=%-20s policy=%-12s checks=%d",
                     agent.get("name", agent["id"]), policy_id, len(checks))

    if not docs:
        log.warning("0 documents built — run with --diagnose to identify the cause")

    if dry_run:
        log.info("DRY RUN — %d documents built, nothing indexed", len(docs))
        if docs:
            log.info("Sample document:\n%s",
                     json.dumps(docs[0][1], indent=2, ensure_ascii=False))
        return

    indexed = bulk_index(docs)
    log.info("Done — indexed %d/%d documents into %s", indexed, len(docs), OS_INDEX)
    if docs and indexed == len(docs):
        removed = delete_stale(synced, ts)
        if removed:
            log.info("Removed %d stale document(s) of checks that no longer exist", removed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ENS SCA → OpenSearch bridge")
    parser.add_argument("--dry-run", action="store_true",
                        help="Fetch data but do not write to OpenSearch")
    parser.add_argument("--diagnose", action="store_true",
                        help="Show agents, available SCA policies, and why 0 docs may occur")
    parser.add_argument("--include-manager", action="store_true",
                        help="Also sync SCA checks from the manager (agent 000)")
    parser.add_argument("--insecure", action="store_true",
                        default=os.getenv("ENS_TLS_INSECURE", "") == "1",
                        help="Do not verify TLS certificates (also ENS_TLS_INSECURE=1)")
    parser.add_argument("--show-tls", action="store_true",
                        help="Print the hosts and TLS verification that would be used, and exit")
    parser.add_argument("--check-connection", action="store_true",
                        help="Only authenticate to the Wazuh API and query the indexer health")
    args = parser.parse_args()

    TLS = tls_config(args.insecure)
    OS_HOST = TLS["os_host"]
    if args.show_tls:
        print("\n".join(describe_tls(TLS)))
        sys.exit(0)
    WAZUH_S, OS_S = make_sessions(TLS)
    for line in describe_tls(TLS):
        log.info(line)
    try:
        main(dry_run=args.dry_run, diagnose_mode=args.diagnose,
             include_manager=args.include_manager, connection_only=args.check_connection)
    except requests.exceptions.SSLError as exc:
        explain_tls_error(exc, TLS)
        sys.exit(2)
