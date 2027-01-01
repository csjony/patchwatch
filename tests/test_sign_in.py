"""The whole sign-in against a small OpenID provider: discovery, PKCE, state, nonce and the signed ID token."""

import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from joserfc import jwt
from joserfc.jwk import RSAKey

from patchwatch import secret_store
from patchwatch.api import create_app
from patchwatch.store import Store


class Provider(HTTPServer):
    """Hands out one ID token per code, and only to someone who knows the code verifier."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server_port}"
        self.key = self.signing_key = RSAKey.generate_key(2048, {"kid": "1"})
        self.claims, self.challenge, self.nonce = {}, "", ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.server
        if self.path == "/jwks":
            return self.answer({"keys": [p.key.as_dict(private=False)]})
        self.answer({"issuer": p.issuer, "authorization_endpoint": f"{p.issuer}/authorize",
                     "token_endpoint": f"{p.issuer}/token", "jwks_uri": f"{p.issuer}/jwks",
                     "id_token_signing_alg_values_supported": ["RS256"]})

    def do_POST(self):
        p = self.server
        form = parse_qs(self.rfile.read(int(self.headers["content-length"])).decode())
        digest = hashlib.sha256(form["code_verifier"][0].encode()).digest()
        if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != p.challenge:
            return self.answer({"error": "invalid_grant"}, 400)
        now = int(time.time())
        claims = {"iss": p.issuer, "aud": "patchwatch", "iat": now, "exp": now + 60, "nonce": p.nonce, **p.claims}
        self.answer({"access_token": "x", "token_type": "Bearer",
                     "id_token": jwt.encode({"alg": "RS256", "kid": "1"}, claims, p.signing_key)})


@pytest.fixture
def provider():
    p = Provider()
    threading.Thread(target=p.serve_forever, daemon=True).start()
    yield p
    p.shutdown()
    p.server_close()


@pytest.fixture
def client(provider, monkeypatch):
    secret_store.clear_cache()
    for name, value in {"OIDC_ISSUER": provider.issuer, "OIDC_CLIENT_ID": "patchwatch", "OIDC_CLIENT_SECRET": "env:CLIENT_SECRET",
                        "HTTPS": "0", "PUBLIC_URL": "https://pw.example", "REVIEWER_GROUPS": "appsec"}.items():
        monkeypatch.setenv(f"PATCHWATCH_{name}", value)
    monkeypatch.setenv("CLIENT_SECRET", "client-secret-value")
    monkeypatch.delenv("PATCHWATCH_DEMO_ROLE", raising=False)
    return TestClient(create_app(Store("sqlite://")), follow_redirects=False)


def sign_in(client, provider, **claims):
    sent = parse_qs(urlsplit(client.get("/login").headers["location"]).query)
    assert sent["redirect_uri"] == ["https://pw.example/auth/callback"] and sent["code_challenge_method"] == ["S256"]
    provider.challenge, provider.nonce, provider.claims = sent["code_challenge"][0], sent["nonce"][0], claims
    return client.get("/auth/callback", params={"code": "c", "state": sent["state"][0]})


def test_sign_in_gives_the_role_of_the_group_and_sign_out_ends_it(client, provider):
    assert client.get("/api/me").status_code == 401
    r = sign_in(client, provider, sub="7", email="rev@corp.example", name="Reviewer", groups=["appsec"])
    cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 307 and "samesite=lax" in cookie and "httponly" in cookie and "max-age=28800" in cookie
    assert client.get("/api/me").json() == {"name": "Reviewer", "email": "rev@corp.example", "role": "reviewer"}
    client.post("/logout")
    assert client.get("/api/me").status_code == 401


def test_a_token_signed_by_someone_else_is_refused(client, provider):
    provider.signing_key = RSAKey.generate_key(2048, {"kid": "1"})
    assert sign_in(client, provider, sub="7", groups=["appsec"]).status_code == 400
    assert client.get("/api/me").status_code == 401


@pytest.mark.parametrize("claims", [{"aud": "another-app"}, {"exp": 1}, {"nonce": "replayed"}, {"iss": "https://evil.example"}])
def test_a_token_for_another_app_time_or_sign_in_is_refused(client, provider, claims):
    assert sign_in(client, provider, sub="7", groups=["appsec"], **claims).status_code == 400
    assert client.get("/api/me").status_code == 401


def test_a_callback_this_browser_did_not_start_is_refused(client, provider):
    assert client.get("/auth/callback", params={"code": "c", "state": "made-up"}).status_code == 400


def test_an_account_outside_the_allowed_domain_gets_no_session(client, provider, monkeypatch):
    monkeypatch.setenv("PATCHWATCH_ALLOWED_DOMAINS", "corp.example")
    assert sign_in(client, provider, sub="7", email="x@other.example", email_verified=True).status_code == 403
    assert client.get("/api/me").status_code == 401
