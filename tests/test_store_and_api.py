import datetime as dt
import os

import pytest
from fastapi.testclient import TestClient

from patchwatch import auth, secret_store
from patchwatch.api import create_app
from patchwatch.models import Finding, Severity
from patchwatch.store import ACCEPTED, FALSE_POSITIVE, FIXED, OPEN, Store

T0 = dt.datetime(2026, 12, 1, tzinfo=dt.UTC)


def f(rule, path="a.py", line=1, code="x = 1", sev=Severity.HIGH):
    return Finding(rule, "test", sev, rule, path, line, code, "msg")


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
        store.triage(ev.id, ACCEPTED, "rev@x", "why", until=T0)


@pytest.fixture
def client(store, monkeypatch):
    secret_store.clear_cache()
    monkeypatch.setenv("UPLOAD_SECRET_FOR_TESTS", "ci-token-0123456789")
    monkeypatch.setenv("PATCHWATCH_UPLOAD_TOKEN", "env:UPLOAD_SECRET_FOR_TESTS")
    monkeypatch.setenv("PATCHWATCH_HTTPS", "0")
    monkeypatch.delenv("PATCHWATCH_OIDC_ISSUER", raising=False)
    return TestClient(create_app(store))


def upload(client, findings, token="ci-token-0123456789", commit="abcd1234"):
    return client.post("/api/projects/notes/scans", headers={"authorization": f"Bearer {token}"},
                       json={"commit": commit, "findings": [x.to_dict() for x in findings]})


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
    body = {"status": "accepted", "reason": "Behind the VPN", "until": "2027-01-31"}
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


def test_dashboard_page_and_assets(client):
    page = client.get("/")
    assert page.status_code == 200 and "window.PATCHWATCH_API" in page.text
    assert client.get("/app.js").status_code == 200
    assert client.get("/fonts/geist-sans-latin-400-normal.woff2").status_code == 200
    assert client.get("/fonts/LICENSE-lucide.txt").status_code == 404
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/secrets.txt").status_code == 404
