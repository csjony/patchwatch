import datetime as dt
import json

import httpx
import pytest

from patchwatch.models import Finding, Severity
from patchwatch.scanners import ai, deps, secrets, semgrep


def rules(findings):
    return sorted(f.rule_id for f in findings)


def test_secrets_finds_real_looking_keys_and_masks_them(write):
    aws = "AKIA" + "Q7WZ3KD9LMX2PRTV"   # built at runtime so this file isn't a "leak" itself
    root = write("app/settings.py", f'AWS_KEY = "{aws}"\nDB = "postgres://app:S3cr3t-pa55@db/app"\n')
    found = secrets.scan(root)
    assert rules(found) == ["secret.aws-access-key", "secret.url-credentials"]
    assert all(aws not in f.snippet and "S3cr3t-pa55" not in f.snippet for f in found)
    assert found[0].severity is Severity.CRITICAL


def test_secrets_ignores_placeholders_and_low_entropy(write):
    root = write("config.py", 'API_KEY = "your-api-key-here"\nPASSWORD = "aaaaaaaaaaaaaaaa"\n'
                              'TOKEN = "${GITHUB_TOKEN}"\n')
    assert secrets.scan(root) == []


def test_secrets_flags_high_entropy_assignment(write):
    root = write("config.py", 'session_secret = "x9Pq2Lm7Vt4Rb8Nw1Zk6"\n')
    assert rules(secrets.scan(root)) == ["secret.generic-high-entropy"]


def test_undeclared_import_is_reported_once(write):
    write("requirements.txt", "fastapi\npyyaml\n")
    write("a.py", "import yaml\nimport fastapi\nimport requests_magic\n")
    root = write("b.py", "from requests_magic import go\nimport os\nfrom . import a\n")
    found = [f for f in ai.scan(root) if f.rule_id == "ai.undeclared-import"]
    assert [f.title for f in found] == ["`requests_magic` is imported but never declared"]


def test_write_routes_need_auth_unless_public_by_design(write):
    root = write("api.py", '''
from fastapi import Depends, FastAPI
app = FastAPI()

@app.post("/notes")
def create(body: dict):
    ...

@app.delete("/notes/{id}")
def remove(id: int, user=Depends(current_user)):
    ...

@app.post("/login")
def login(email: str, password: str):
    ...

@app.get("/notes")
def listing():
    ...
''')
    found = [f for f in ai.scan(root) if f.rule_id == "ai.unauthenticated-write"]
    assert [f.title for f in found] == ["`POST` route `create` has no authentication"]


def test_unfinished_security_comments(write):
    root = write("x.js", "// TODO: add auth check here\n// In a real app you should hash this\nconst a = 1; // todo: refactor\n")
    assert [f.line for f in ai.scan(root) if f.rule_id == "ai.unfinished-security"] == [1, 2]


def test_fingerprint_ignores_line_moves_and_whitespace():
    a = Finding("r", "s", Severity.HIGH, "t", "a.py", 10, "x  =  eval(y)", "m")
    b = Finding("r", "s", Severity.HIGH, "t", "a.py", 42, "x = eval(y)", "m")
    c = Finding("r", "s", Severity.HIGH, "t", "b.py", 10, "x = eval(y)", "m")
    assert a.fingerprint == b.fingerprint != c.fingerprint


def test_finding_round_trips_through_json():
    f = Finding("r", "s", Severity.CRITICAL, "t", "a.py", 1, "x", "m", "fix", "CWE-1", ["a"])
    assert Finding.from_dict(json.loads(json.dumps(f.to_dict()))) == f


def fake_registry(existing: dict[str, str], vulns: dict[str, list[dict]] | None = None):
    vulns = vulns or {}

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "pypi.org" in url or "registry.npmjs.org" in url:
            name = url.rstrip("/").split("/")[-2 if "pypi.org" in url else -1].replace("%2F", "/")
            if name not in existing:
                return httpx.Response(404)
            created = existing[name]
            if "pypi.org" in url:
                return httpx.Response(200, json={"releases": {"1.0": [{"upload_time_iso_8601": created}]}})
            return httpx.Response(200, json={"time": {"created": created}})
        if url.endswith("/querybatch"):
            qs = json.loads(req.content)["queries"]
            results = [{"vulns": [{"id": v["id"]} for v in vulns.get(q["package"]["name"], [])]} for q in qs]
            return httpx.Response(200, json={"results": results})
        if "/v1/vulns/" in url:
            vid = url.rsplit("/", 1)[-1]
            return httpx.Response(200, json=next(v for vs in vulns.values() for v in vs if v["id"] == vid))
        return httpx.Response(500)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_deps_flags_missing_new_and_vulnerable_packages(write):
    write("requirements.txt", "requests==2.31.0\nfastapi-auth-guard\nfreshpkg\n")
    root = write("web/package.json", json.dumps({"dependencies": {"express": "4.17.1", "left-padd": "^1.0.0"}}))
    client = fake_registry(
        {"requests": "2012-01-01T00:00:00Z", "freshpkg": "2026-12-20T00:00:00Z", "express": "2010-12-29T00:00:00Z"},
        {"requests": [
            {"id": "GHSA-9wx4-h78v-vm56", "summary": "Session verify flag not kept",
             "aliases": ["CVE-2024-35195"], "database_specific": {"severity": "MODERATE"},
             "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]},
            # The same flaw again under its PYSEC id: merged, not counted twice.
            {"id": "PYSEC-2024-99", "aliases": ["CVE-2024-35195"],
             "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}]}]},
            {"id": "GHSA-j8r2-6x86-q33q", "summary": "Proxy-Authorization header leaked on redirect",
             "aliases": ["CVE-2024-47081"], "database_specific": {"severity": "HIGH"},
             "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.32.4"}]}]}]},
        ]},
    )
    found = deps.scan(root, client, now=dt.datetime(2026, 12, 25, tzinfo=dt.UTC))
    by_rule = {f.rule_id: f for f in found}
    assert set(by_rule) == {"dependency.not-on-registry", "dependency.brand-new", "dependency.known-vulnerabilities"}
    assert sorted(f.snippet for f in found if f.rule_id == "dependency.not-on-registry") == ["fastapi-auth-guard", "left-padd"]
    vuln = by_rule["dependency.known-vulnerabilities"]
    # One finding for the package: the worst severity, both CVEs, one upgrade that fixes both.
    assert vuln.title == "requests 2.31.0 has 2 known vulnerabilities"
    assert vuln.severity is Severity.HIGH and vuln.cwe == "CVE-2024-35195, CVE-2024-47081"
    assert "2.32.4" in vuln.fix and "2.32.0" not in vuln.fix


@pytest.mark.skipif(not semgrep.available(), reason="semgrep not installed")
def test_semgrep_rules_on_the_sample_app(example):
    found = semgrep.scan(example)
    got = set(rules(found))
    for rule in ["py.sql-built-from-strings", "py.tls-verification-off", "py.shell-command-from-input",
                 "py.unsafe-deserialization", "py.jwt-signature-not-checked", "py.predictable-token",
                 "py.weak-password-hash", "py.path-from-request", "py.cors-any-origin-with-credentials",
                 "js.sql-built-from-strings", "js.eval-of-input", "js.command-from-input",
                 "js.jwt-without-verification", "js.predictable-token", "js.html-from-variable"]:
        assert rule in got, rule
    assert len([f for f in found if f.rule_id == "py.sql-built-from-strings"]) == 3
    assert all(f.snippet and f.snippet != "requires login" for f in found)
