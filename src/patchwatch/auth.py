"""Single sign-on with any OpenID Connect provider, and roles from its groups claim.

Sign-in uses the authorization code flow with PKCE. The provider is found through its
discovery document, so Okta, Entra ID, Google Workspace, Keycloak or the auth-server
project all work with only an issuer URL, a client id and a client secret reference.

Roles come from the `groups` claim:
    PATCHWATCH_ADMIN_GROUPS     can do everything
    PATCHWATCH_REVIEWER_GROUPS  can accept risks and mark false positives
    anyone else who signs in    can read findings
"""

from __future__ import annotations

import hmac
import os
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from fastapi import Depends, HTTPException, Request

from . import secret_store


class Role(IntEnum):
    VIEWER = 1
    REVIEWER = 2
    ADMIN = 3


@dataclass(frozen=True)
class User:
    sub: str
    email: str
    name: str
    role: Role


def _groups(var: str) -> set[str]:
    return {g.strip() for g in os.environ.get(var, "").split(",") if g.strip()}


def role_for(groups: list[str] | None) -> Role:
    gs = set(groups or [])
    if gs & _groups("PATCHWATCH_ADMIN_GROUPS"):
        return Role.ADMIN
    if gs & _groups("PATCHWATCH_REVIEWER_GROUPS"):
        return Role.REVIEWER
    return Role.VIEWER


def user_from_claims(claims: dict[str, Any]) -> User:
    return User(
        sub=str(claims["sub"]),
        email=str(claims.get("email", "")),
        name=str(claims.get("name") or claims.get("email") or claims["sub"]),
        role=role_for(claims.get("groups")),
    )


def oidc_client() -> Any:
    """The OAuth client for the configured provider, or None when SSO isn't configured."""
    issuer = os.environ.get("PATCHWATCH_OIDC_ISSUER")
    if not issuer:
        return None
    from authlib.integrations.starlette_client import OAuth

    oauth = OAuth()
    oauth.register(
        "sso",
        server_metadata_url=issuer.rstrip("/") + "/.well-known/openid-configuration",
        client_id=os.environ["PATCHWATCH_OIDC_CLIENT_ID"],
        client_secret=secret_store.setting("OIDC_CLIENT_SECRET"),
        client_kwargs={"scope": "openid email profile groups", "code_challenge_method": "S256"},
    )
    return oauth.sso


def current_user(request: Request) -> User:
    data = request.session.get("user")
    if data:
        return User(data["sub"], data["email"], data["name"], Role(data["role"]))
    demo = os.environ.get("PATCHWATCH_DEMO_ROLE")  # local development and the public demo only
    if demo:
        return User("demo", "demo@example.com", "Demo reviewer", Role[demo.upper()])
    raise HTTPException(401, "Sign in first")


def require(role: Role) -> Any:
    def check(user: User = Depends(current_user)) -> User:
        if user.role < role:
            raise HTTPException(403, f"Needs the {role.name.lower()} role")
        return user

    return check


def check_upload_token(request: Request) -> None:
    """CI uploads scan results with a bearer token; compared in constant time."""
    expected = secret_store.setting("UPLOAD_TOKEN")
    got = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not got or not hmac.compare_digest(got.encode(), expected.encode()):
        raise HTTPException(401, "Invalid upload token")
