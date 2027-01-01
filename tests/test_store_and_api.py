import base64
import datetime as dt
import hashlib
import os
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from patchwatch import auth, secret_store
from patchwatch.api import create_app
from patchwatch.models import Finding, Severity
from patchwatch.store import ACCEPTED, FALSE_POSITIVE, FIXED, OPEN, Store

T0 = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


def f(rule, path="a.py", line=1, code="x = 1", sev=Severity.HIGH, scanner="semgrep"):
    return Finding(rule, scanner, sev, rule, path, line, code, "msg")


@pytest.fixture
def store():
    # CI also runs these against PostgreSQL by setting PATCHWATCH_TEST_DATABASE_URL.
    url = os.environ.get("PATCHWATCH_TEST_DATABASE_URL")
    if not url:
        return Store("sqlite://")
    from sqlalchemy import create_engine

    from patchwatch.store import Base

    engine = create_engine(url)
    Base.metadata.drop_all(engine)
    return Store(engine=engine)


def test_lifecycle_new_fixed_reopened(store):
    r1 = store.ingest("p", "aaaa111", [f("sql"), f("eval", code="eval(x)")], at=T0)
    assert r1.counts() == {"new": 2, "reopened": 0, "fixed": 0, "still_open": 0}
    r2 = store.ingest("p", "bbbb222", [f("eval", line=9, code="eval(x)")], at=T0 + dt.timedelta(days=1))
    assert r2.counts() == {"new": 0, "reopened": 0, "fixed": 1, "still_open": 1}
    r3 = store.ingest("p", "cccc333", [f("sql"), f("eval", code="eval(x)")], at=T0 + dt.timedelta(days=2))
    assert r3.counts() == {"new": 0, "reopened": 1, "fixed": 0, "still_open": 2}
    sql = next(i for i in store.issues("p") if i.rule_id == "sql")
    assert [e.kind for e in sql.events] == ["opened", "fixed", "reopened"]
    eval_ = next(i for i in store.issues("p") if i.rule_id == "eval")
    assert eval_.line == 1 and eval_.status == OPEN


def test_sla_due_dates_by_severity(store):
    store.ingest("p", "aaaa111", [f("c", sev=Severity.CRITICAL), f("l", sev=Severity.LOW)], at=T0)
    due = {i.rule_id: i.due.replace(tzinfo=dt.UTC) for i in store.issues("p")}
    assert due == {"c": T0 + dt.timedelta(days=3), "l": T0 + dt.timedelta(days=90)}
    late = T0 + dt.timedelta(days=4)
    assert [i.rule_id for i in store.issues("p") if i.overdue(late)] == ["c"]


def test_accepted_risk_expires_and_reopens(store):
    store.ingest("p", "aaaa111", [f("sql")], at=T0)
    issue = store.issues("p")[0]
    with pytest.raises(ValueError, match="reason"):
        store.triage(issue.id, ACCEPTED, "rev@x", "  ", until=T0 + dt.timedelta(days=10))
    with pytest.raises(ValueError, match="end date"):
        store.triage(issue.id, ACCEPTED, "rev@x", "internal only")
    store.triage(issue.id, ACCEPTED, "rev@x", "Internal admin tool", until=T0 + dt.timedelta(days=10), at=T0)
    assert store.ingest("p", "b", [f("sql")], at=T0 + dt.timedelta(days=5)).counts()["reopened"] == 0
    r = store.ingest("p", "c", [f("sql")], at=T0 + dt.timedelta(days=11))
    assert r.counts()["reopened"] == 1
    assert [e.kind for e in store.issues("p")[0].events][-1] == "acceptance_expired"


def test_false_positive_stays_closed_and_fixed_cannot_be_triaged(store):
    store.ingest("p", "a", [f("sql"), f("eval", code="eval(x)")], at=T0)
    sql, ev = sorted(store.issues("p"), key=lambda i: i.rule_id)[1], sorted(store.issues("p"), key=lambda i: i.rule_id)[0]
    store.triage(sql.id, FALSE_POSITIVE, "rev@x", "Constant query", at=T0)
    store.ingest("p", "b", [f("sql")], at=T0 + dt.timedelta(days=1))
    status = {i.rule_id: i.status for i in store.issues("p")}
    assert status == {"sql": FALSE_POSITIVE, "eval": FIXED}
    with pytest.raises(ValueError, match="already fixed"):
        store.triage(ev.id, ACCEPTED, "rev@x", "why", until=T0 + dt.timedelta(days=9), at=T0)


def test_a_scanner_that_did_not_finish_fixes_nothing(store):
    both = [f("sql"), f("CVE", code="requests==2.31.0", scanner="deps")]
    store.ingest("p", "aaaa", both, at=T0)
    # The registry was down: deps found nothing because it looked at nothing.
    r = store.ingest("p", "bbbb", [], at=T0 + dt.timedelta(days=1), scanners=["semgrep", "secrets", "ai"])
    assert r.counts()["fixed"] == 1
    assert {i.rule_id: i.status for i in store.issues("p")} == {"sql": FIXED, "CVE": OPEN}


def test_a_finding_that_gets_worse_has_less_time_and_reopens_an_accepted_risk(store):
    store.ingest("p", "aaaa", [f("dep", sev=Severity.LOW)], at=T0)
    store.triage(store.issues("p")[0].id, ACCEPTED, "rev@x", "Low, not reachable", until=T0 + dt.timedelta(days=60), at=T0)
    r = store.ingest("p", "bbbb", [f("dep", sev=Severity.CRITICAL)], at=T0 + dt.timedelta(days=5))
    issue = store.issues("p")[0]
    assert r.counts()["reopened"] == 1 and issue.status == OPEN and issue.severity == Severity.CRITICAL
    assert issue.due.replace(tzinfo=dt.UTC) == T0 + dt.timedelta(days=8)
    assert issue.events[-1].kind == "severity_changed" and issue.events[-1].note == "low to critical"


def test_an_accepted_risk_runs_out_without_a_scan(store):
    store.ingest("p", "aaaa", [f("sql")], at=T0)
    issue = store.issues("p")[0]
    with pytest.raises(ValueError, match="future"):
        store.triage(issue.id, ACCEPTED, "rev@x", "why", until=T0, at=T0)
    store.triage(issue.id, ACCEPTED, "rev@x", "why", until=T0 + dt.timedelta(days=10), at=T0)
    assert store.expire_acceptances(T0 + dt.timedelta(days=9)) == 0
    assert store.expire_acceptances(T0 + dt.timedelta(days=10)) == 1
    assert store.issues("p")[0].status == OPEN


@pytest.mark.skipif("PATCHWATCH_TEST_DATABASE_URL" not in os.environ, reason="needs PostgreSQL's row locks")
def test_uploads_at_the_same_moment_open_each_finding_once(store):
    found = [f(f"r{n}", line=n) for n in range(20)]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda n: store.ingest("race", f"c{n}", found), range(8)))
    assert sorted(len(r.new) for r in results) == [0] * 7 + [20]
    assert len(store.issues("race")) == 20 and len(store.scans("race")) == 8


@pytest.fixture
def client(store, monkeypatch):
    secret_store.clear_cache()
    monkeypatch.setenv("UPLOAD_SECRET_FOR_TESTS", "ci-token-0123456789")
    monkeypatch.setenv("PATCHWATCH_UPLOAD_TOKEN", "env:UPLOAD_SECRET_FOR_TESTS")
    monkeypatch.setenv("PATCHWATCH_HTTPS", "0")
    monkeypatch.delenv("PATCHWATCH_OIDC_ISSUER", raising=False)
    return TestClient(create_app(store))


def upload(client, findings, token="ci-token-0123456789", commit="abcd1234", **extra):
    return client.post("/api/projects/notes/scans", headers={"authorization": f"Bearer {token}"},
                       json={"commit": commit, "findings": [x.to_dict() for x in findings], **extra})


def test_a_malformed_upload_is_refused_and_changes_nothing(client, store):
    assert upload(client, [f("sql")]).status_code == 200
    bad = {**f("x").to_dict(), "severity": "catastrophic"}
    for findings in ([bad], [{"rule_id": "x"}], [{**f("x").to_dict(), "path": "a" * 501}]):
        r = client.post("/api/projects/notes/scans", headers={"authorization": "Bearer ci-token-0123456789"},
                        json={"commit": "abcd1234", "findings": findings})
        assert r.status_code == 422
    assert [i.status for i in store.issues("notes")] == [OPEN] and len(store.scans("notes")) == 1


def test_the_page_runs_only_its_own_scripts_and_findings_are_not_cached(client, monkeypatch):
    page = client.get("/")
    inline = page.text.split("<script>")[1].split("</script>")[0]
    digest = base64.b64encode(hashlib.sha256(inline.encode()).digest()).decode()
    csp = page.headers["content-security-policy"]
    assert f"script-src 'self' 'sha256-{digest}'" in csp and "frame-ancestors 'none'" in csp
    monkeypatch.setenv("PATCHWATCH_DEMO_ROLE", "viewer")
    assert client.get("/api/projects/notes/issues").headers["cache-control"] == "no-store"


def test_upload_needs_the_token_and_gates_on_new_findings(client):
    assert upload(client, [], token="wrong").status_code == 401
    r = upload(client, [f("sql", sev=Severity.HIGH), f("note", sev=Severity.LOW)]).json()
    assert r["new"] == 2 and r["passed"] is False and [b["rule_id"] for b in r["blocking"]] == ["sql"]
    again = upload(client, [f("sql", sev=Severity.HIGH)], commit="eeee5555").json()
    assert again["passed"] is True and again["fixed"] == 1


def test_reading_needs_sign_in_and_triage_needs_reviewer(client, monkeypatch):
    upload(client, [f("sql")])
    assert client.get("/api/projects/notes/issues").status_code == 401
    monkeypatch.setenv("PATCHWATCH_DEMO_ROLE", "viewer")
    issues = client.get("/api/projects/notes/issues").json()
    assert issues[0]["status"] == "open" and issues[0]["events"][0]["kind"] == "opened"
    body = {"status": "accepted", "reason": "Behind the VPN", "until": (dt.date.today() + dt.timedelta(days=30)).isoformat()}
    assert client.post(f"/api/issues/{issues[0]['id']}/triage", json=body).status_code == 403
    monkeypatch.setenv("PATCHWATCH_DEMO_ROLE", "reviewer")
    r = client.post(f"/api/issues/{issues[0]['id']}/triage", json=body)
    assert r.status_code == 200 and r.json()["status"] == "accepted"
    assert client.post(f"/api/issues/{issues[0]['id']}/triage", json={"status": "accepted", "reason": "x"}).status_code == 422


def test_roles_come_from_groups(monkeypatch):
    monkeypatch.setenv("PATCHWATCH_ADMIN_GROUPS", "security-admins")
    monkeypatch.setenv("PATCHWATCH_REVIEWER_GROUPS", "appsec, leads")
    assert auth.role_for(["engineering", "leads"]) is auth.Role.REVIEWER
    assert auth.role_for(["security-admins"]) is auth.Role.ADMIN
    assert auth.role_for(None) is auth.Role.VIEWER
    u = auth.user_from_claims({"sub": "1", "email": "a@x.io", "groups": ["appsec"]})
    assert u.role is auth.Role.REVIEWER and u.name == "a@x.io"


def test_who_may_read_can_be_limited_to_groups_or_domains(monkeypatch):
    claims = {"sub": "1", "email": "sam@gmail.example", "email_verified": True}
    assert auth.user_from_claims(claims).role is auth.Role.VIEWER
    monkeypatch.setenv("PATCHWATCH_ALLOWED_DOMAINS", "corp.example")
    with pytest.raises(auth.NotAllowed):
        auth.user_from_claims(claims)
    assert auth.user_from_claims({**claims, "email": "sam@Corp.example"}).role is auth.Role.VIEWER
    with pytest.raises(auth.NotAllowed):  # the provider hasn't checked that the address is theirs
        auth.user_from_claims({**claims, "email": "sam@corp.example", "email_verified": False})
    monkeypatch.setenv("PATCHWATCH_VIEWER_GROUPS", "engineering")
    assert auth.user_from_claims({**claims, "groups": "engineering"}).role is auth.Role.VIEWER


def test_a_provider_open_to_anyone_needs_a_limit(monkeypatch):
    monkeypatch.setenv("PATCHWATCH_OIDC_ISSUER", "https://accounts.google.com")
    with pytest.raises(RuntimeError, match="anyone can sign in"):
        auth.oidc_client()


def test_dashboard_page_and_assets(client):
    page = client.get("/")
    assert page.status_code == 200 and "window.PATCHWATCH_API" in page.text
    assert client.get("/app.js").status_code == 200
    assert client.get("/fonts/geist-sans-latin-400-normal.woff2").status_code == 200
    assert client.get("/fonts/LICENSE-lucide.txt").status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/secrets.txt").status_code == 404
