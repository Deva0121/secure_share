from __future__ import annotations

import base64
import re
import time
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

from ssd.keystore import MemoryKeyring
from ssd.portal.app import create_app
from ssd.portal.config import parse_config

DOMAIN = "gmail.com"
ISSUER = "https://idp.ambaricloud.example/oauth2/default"
CLIENT_ID = "0oaTESTCLIENT"


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("SSD_AUDIT_HMAC_KEY", base64.b64encode(b"a" * 32).decode())
    monkeypatch.setenv("SSD_PIN_PEPPER", base64.b64encode(b"p" * 32).decode())
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "1")
    monkeypatch.delenv("SSD_OIDC_CLIENT_SECRET", raising=False)


def raw_config(tmp_path: Path, **portal) -> dict:
    p = {
        "environment": "development", "public_origin": "http://localhost", "bind_host": "127.0.0.1",
        "port": 8080, "data_dir": str(tmp_path / "data"), "kek_provider": "local-dev",
        "scanner": "dev-eicar", "keystore": "memory", "dev_login": True, "access_source": "managed",
        "bootstrap_admins": [f"admin@{DOMAIN}"], "requests_per_minute": 100000,
        "auth_requests_per_minute": 100000, "max_file_bytes": 5 * 1024 * 1024,
    }
    p.update(portal)
    return {"auth": {"mode": "okta_oidc", "issuer": ISSUER, "client_id": CLIENT_ID, "allowed_domains": [DOMAIN],
                     "group_role_map": {"SS-Users": "user", "SS-Admins": "administrator", "SS-Auditors": "auditor"}},
            "portal": p}


class FakeProvider:
    """Stands in for the IdP: local RSA key, fake JWKS, scripted token responses."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})
        self._jwks = {"keys": [jwk]}
        self.issued: dict[str, str] = {}
        self.claims_override: dict = {}
        self.last_begin: dict = {}

    def jwks(self, force: bool = False) -> dict:
        return self._jwks

    def sign(self, claims: dict, alg: str = "RS256", kid: str = "k1", key=None) -> str:
        return jwt.encode(claims, key or self.key, algorithm=alg, headers={"kid": kid})

    def begin(self, redirect_uri, **kw):
        from ssd.auth.oidc import AuthRequest, pkce_pair
        from ssd.crypto import new_token
        state, nonce = new_token(), new_token()
        verifier, _ = pkce_pair()
        self.last_begin = {"state": state, "nonce": nonce, **kw}
        return AuthRequest(f"{ISSUER}/v1/authorize?state={state}", state, nonce, verifier)

    def exchange(self, code, verifier, redirect_uri, secret):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "00u" + code, "iat": now, "exp": now + 300,
                  "nonce": self.last_begin["nonce"], "email": f"{code}@{DOMAIN}", "name": code.title(),
                  "amr": ["pwd", "mfa"], "auth_time": now, "groups": ["SS-Users"]}
        claims.update(self.claims_override)
        return {"id_token": self.sign(claims)}


@pytest.fixture
def provider():
    return FakeProvider()


@pytest.fixture
def make_app(tmp_path, provider):
    def _make(**portal):
        cfg = parse_config(raw_config(tmp_path, **portal))
        app = create_app(cfg, provider=provider, keyring_backend=MemoryKeyring())
        app.config["TESTING"] = True
        return app
    return _make


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def portal(app):
    return app.extensions["ssp"]


def csrf_of(client) -> str:
    html = client.get("/login" if not getattr(client, "_signed_in", False) else "/settings").get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf meta tag missing"
    return m.group(1)


class Browser:
    def __init__(self, app, email: str | None = None) -> None:
        self.app = app
        self.c = app.test_client()
        self.email = email
        self.csrf = ""

    def refresh_csrf(self) -> None:
        html = self.c.get("/settings" if self.email else "/login").get_data(as_text=True)
        m = re.search(r'name="csrf-token" content="([^"]+)"', html)
        self.csrf = m.group(1) if m else ""

    def get(self, url, **kw):
        return self.c.get(url, **kw)

    def post(self, url, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf:
            data.setdefault("csrf_token", self.csrf)
        return self.c.post(url, data=data, **kw)


def grant(portal, email: str, role: str = "user") -> None:
    portal.db.run("INSERT OR REPLACE INTO app_access(email, role, status, granted_by, granted_at) VALUES (?,?,?,?,?)",
                  (email, role, "active", "test", time.time()))


@pytest.fixture
def login(app, portal):
    def _login(local: str, role: str = "user", granted: bool = True) -> Browser:
        email = f"{local}@{DOMAIN}"
        if granted and email != f"admin@{DOMAIN}":
            grant(portal, email, role)
        b = Browser(app)
        b.refresh_csrf()
        r = b.post("/auth/dev-login", {"email": email, "next": "/dashboard"})
        assert r.status_code in (302, 403), r.status_code
        if r.status_code == 302:
            b.email = email
            b.refresh_csrf()
        return b
    return _login


def stepup(b: Browser) -> None:
    r = b.post("/auth/dev-stepup", {"next": "/dashboard"})
    assert r.status_code == 302
    b.refresh_csrf()


def actor_for(portal, email: str):
    from ssd.portal.service import Actor
    from ssd.auth.rbac import Role
    row = portal.db.one("SELECT * FROM sessions WHERE upn=? ORDER BY created_at DESC", (email,))
    return Actor(oid=row["oid"], email=email, name=row["name"], roles=tuple(Role(r) for r in row["roles"].split(",")),
                 auth_time=row["auth_time"], mfa=True, session_hash=row["id_hash"], dev=True)
