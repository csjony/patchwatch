"""The Patchwatch server: findings dashboard, triage and scan uploads from CI."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import secrets
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from . import auth, secret_store
from .auth import Role, User
from .models import Finding, Severity
from .store import Store

WEB = Path(__file__).parent / "web"
log = logging.getLogger("patchwatch")
log.addFilter(secret_store.RedactSecrets())


class Upload(BaseModel):
    commit: str = Field(min_length=4, max_length=64)
    label: str = Field("", max_length=200)
    findings: list[dict[str, Any]]
    fail_on: str = "high"


class Triage(BaseModel):
    status: str = Field(pattern="^(accepted|false_positive|open)$")
    reason: str = Field("", max_length=2000)
    until: dt.date | None = None


def create_app(store: Store | None = None) -> FastAPI:
    # Secrets first: a misconfigured secret should stop the server before it touches the database.
    session_key = secret_store.setting("SESSION_KEY", default=secrets.token_urlsafe(32))
    store = store or Store(os.environ.get("PATCHWATCH_DATABASE_URL", "sqlite:///patchwatch.db"))
    app = FastAPI(title="Patchwatch", version="1.0.0")
    app.add_middleware(SessionMiddleware, secret_key=session_key, same_site="lax",
                       https_only=os.environ.get("PATCHWATCH_HTTPS", "1") == "1")
    sso = auth.oidc_client()

    project = os.environ.get("PATCHWATCH_PROJECT", "default")
    page = (WEB / "index.html").read_text().replace(
        '<script src="app.js"></script>',
        f'<script>window.PATCHWATCH_API = {json.dumps({"project": project})};</script><script src="app.js"></script>')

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
        return await sso.authorize_redirect(request, str(request.url_for("callback")))

    @app.get("/auth/callback", name="callback")
    async def callback(request: Request) -> RedirectResponse:
        if sso is None:
            raise HTTPException(404)
        token = await sso.authorize_access_token(request)
        user = auth.user_from_claims(token["userinfo"])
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
        return [i.as_dict(now) for i in store.issues(project, status)]

    @app.get("/api/projects/{project}/scans")
    def scans(project: str, _: User = Depends(auth.current_user)) -> list[dict[str, Any]]:
        return [{"id": s.id, "commit": s.commit, "label": s.label, "at": s.at.isoformat(), **s.summary}
                for s in store.scans(project)]

    @app.post("/api/projects/{project}/scans", dependencies=[Depends(auth.check_upload_token)])
    def upload(project: str, body: Upload) -> dict[str, Any]:
        findings = [Finding.from_dict(f) for f in body.findings]
        result = store.ingest(project, body.commit, findings, label=body.label)
        threshold = Severity.parse(body.fail_on)
        blocking = [f.to_dict() for f in result.new + result.reopened if f.severity >= threshold]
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
