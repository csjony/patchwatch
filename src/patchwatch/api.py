"""The Patchwatch server: findings dashboard, triage and scan uploads from CI."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import logging
import os
import secrets
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Literal

from authlib.integrations.base_client.errors import OAuthError
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi import Path as PathParam
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import Response

from . import auth, secret_store
from .auth import Role, User
from .models import Finding, Severity
from .store import Store

WEB = Path(__file__).parent / "web"
log = logging.getLogger("patchwatch")
SESSION_HOURS = 8  # roles come from the identity provider, so look at them again every working day


class UploadedFinding(BaseModel):
    """One finding of a scan, with the limits of the columns it's stored in."""

    rule_id: str = Field(min_length=1, max_length=200)
    scanner: Literal["semgrep", "secrets", "ai", "deps"]
    severity: Literal["low", "medium", "high", "critical"]
    title: str = Field(max_length=300)
    path: str = Field(max_length=500)
    line: int = Field(ge=0, le=10_000_000)
    snippet: str = Field(max_length=2000)
    message: str = Field(max_length=20_000)
    fix: str = Field("", max_length=5000)
    cwe: str = Field("", max_length=1000)
    tags: list[str] = Field(default_factory=list, max_length=20)

    def finding(self) -> Finding:
        return Finding.from_dict(self.model_dump())


class Upload(BaseModel):
    commit: str = Field(min_length=4, max_length=64)
    label: str = Field("", max_length=200)
    findings: list[UploadedFinding] = Field(max_length=20_000)
    completed: list[str] | None = None  # scanners that finished; findings of the others aren't closed
    fail_on: Literal["low", "medium", "high", "critical", "never"] = "high"


class Triage(BaseModel):
    status: str = Field(pattern="^(accepted|false_positive|open)$")
    reason: str = Field("", max_length=2000)
    until: dt.date | None = None


def create_app(store: Store | None = None) -> FastAPI:
    secret_store.install_redaction()
    # Secrets first: a misconfigured secret should stop the server before it touches the database.
    session_key = secret_store.setting("SESSION_KEY", default=secrets.token_urlsafe(32))
    store = store or Store(os.environ.get("PATCHWATCH_DATABASE_URL", "sqlite:///patchwatch.db"))
    app = FastAPI(title="Patchwatch", version="1.0.0")
    app.add_middleware(SessionMiddleware, secret_key=session_key, same_site="lax", max_age=SESSION_HOURS * 3600,
                       https_only=os.environ.get("PATCHWATCH_HTTPS", "1") == "1")
    sso = auth.oidc_client()
    public_url = os.environ.get("PATCHWATCH_PUBLIC_URL", "").rstrip("/")

    @app.middleware("http")
    async def headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        r = await call_next(request)
        r.headers["Content-Security-Policy"] = csp
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "same-origin"
        if request.url.path.startswith("/api/"):
            r.headers["Cache-Control"] = "no-store"  # findings describe how to attack the code
        return r

    project = os.environ.get("PATCHWATCH_PROJECT", "default")
    config = "window.PATCHWATCH_API = " + json.dumps({"project": project}).replace("<", "\\u003c") + ";"
    page = (WEB / "index.html").read_text().replace(
        '<script src="app.js"></script>', f'<script>{config}</script><script src="app.js"></script>')
    # The page shows code from the repositories it scans, so no script runs unless it's ours.
    digest = base64.b64encode(hashlib.sha256(config.encode()).digest()).decode()
    csp = (f"default-src 'self'; script-src 'self' 'sha256-{digest}'; style-src 'self' 'unsafe-inline'; "
           "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")

    @app.get("/", include_in_schema=False)
    def index() -> HTMLResponse:
        return HTMLResponse(page)

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/login")
    async def login(request: Request) -> Any:
        if sso is None:
            raise HTTPException(404, "Single sign-on isn't configured")
        # Behind a proxy the Host header may not be ours; PATCHWATCH_PUBLIC_URL settles it.
        back = f"{public_url}/auth/callback" if public_url else str(request.url_for("callback"))
        return await sso.authorize_redirect(request, back)

    @app.get("/auth/callback", name="callback")
    async def callback(request: Request) -> RedirectResponse:
        if sso is None:
            raise HTTPException(404)
        try:
            token = await sso.authorize_access_token(request)
            user = auth.user_from_claims(token["userinfo"])
        except auth.NotAllowed as e:
            log.warning("sign-in refused: %s", e)
            raise HTTPException(403, "Your account has no access to Patchwatch") from None
        except (OAuthError, KeyError):  # a stale or forged answer: wrong state, code or signature
            raise HTTPException(400, "Sign-in failed, please try again") from None
        request.session.clear()
        request.session["user"] = {"sub": user.sub, "email": user.email, "name": user.name, "role": int(user.role)}
        log.info("sign-in %s as %s", user.email, user.role.name)
        return RedirectResponse("/")

    @app.post("/logout")
    def logout(request: Request) -> dict[str, bool]:
        request.session.clear()
        return {"ok": True}

    @app.get("/api/me")
    def me(user: User = Depends(auth.current_user)) -> dict[str, Any]:
        return {"name": user.name, "email": user.email, "role": user.role.name.lower()}

    @app.get("/api/projects/{project}/issues")
    def issues(project: str, status: str | None = None, _: User = Depends(auth.current_user)) -> list[dict[str, Any]]:
        now = dt.datetime.now(dt.UTC)
        store.expire_acceptances(now)
        return [i.as_dict(now) for i in store.issues(project, status)]

    @app.get("/api/projects/{project}/scans")
    def scans(project: str, _: User = Depends(auth.current_user)) -> list[dict[str, Any]]:
        return [{"id": s.id, "commit": s.commit, "label": s.label, "at": s.at.isoformat(), **s.summary}
                for s in store.scans(project)]

    @app.post("/api/projects/{project}/scans", dependencies=[Depends(auth.check_upload_token)])
    def upload(body: Upload, project: str = PathParam(min_length=1, max_length=200)) -> dict[str, Any]:
        findings = [f.finding() for f in body.findings]
        result = store.ingest(project, body.commit, findings, label=body.label, scanners=body.completed)
        blocking = [] if body.fail_on == "never" else [
            f.to_dict() for f in result.new + result.reopened if f.severity >= Severity.parse(body.fail_on)]
        return {"scan": result.scan_id, **result.counts(), "passed": not blocking, "blocking": blocking}

    @app.post("/api/issues/{issue_id}/triage")
    def triage(issue_id: int, body: Triage, user: User = Depends(auth.require(Role.REVIEWER))) -> dict[str, Any]:
        until = dt.datetime.combine(body.until, dt.time(), dt.UTC) if body.until else None
        try:
            issue = store.triage(issue_id, body.status, user.email or user.name, body.reason, until)
        except KeyError:
            raise HTTPException(404, "No such finding") from None
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        return issue.as_dict(dt.datetime.now(dt.UTC))

    @app.get("/fonts/{name}", include_in_schema=False)
    def font(name: str) -> FileResponse:
        path = WEB / "fonts" / name
        if not name.endswith(".woff2") or "/" in name or not path.is_file():
            raise HTTPException(404)
        return FileResponse(path, media_type="font/woff2")

    # Last, so it doesn't shadow the routes above.
    @app.get("/{name}", include_in_schema=False)
    def asset(name: str) -> FileResponse:
        if name not in ("app.js", "demo.css"):
            raise HTTPException(404)
        return FileResponse(WEB / name)

    return app
