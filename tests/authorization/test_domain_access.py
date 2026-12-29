"""access_source = "domain": every verified user of the company domain may sign in as a standard user."""
from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import DOMAIN, Browser, stepup


@pytest.fixture
def dapp(make_app):
    return make_app(access_source="domain")


def oidc_login(app, local: str):
    b = Browser(app)
    loc = b.get("/auth/start").headers["Location"]
    state = parse_qs(urlparse(loc).query)["state"][0]
    r = b.get(f"/auth/callback?code={local}&state={state}")
    b.email = f"{local}@{DOMAIN}"
    b.refresh_csrf()
    return b, r


def test_domain_user_auto_provisioned_as_user(dapp):
    p = dapp.extensions["ssp"]
    b, r = oidc_login(dapp, "newhire")
    assert r.status_code == 302 and b.get("/dashboard").status_code == 200
    row = p.db.one("SELECT * FROM app_access WHERE email=?", (f"newhire@{DOMAIN}",))
    assert row["role"] == "user" and row["granted_by"] == "auto:domain" and row["oid"]
    assert b.get("/admin/access").status_code == 403  # no elevated rights
    assert p.audit.query(event="access.auto_provision")


def test_other_domain_still_rejected(dapp, provider):
    provider.claims_override = {"email": "outsider@yahoo.com"}
    b, r = oidc_login(dapp, "outsider")
    assert r.status_code == 401
    assert dapp.extensions["ssp"].db.one("SELECT COUNT(*) n FROM app_access WHERE email LIKE '%yahoo.com'")["n"] == 0


def test_lookalike_domain_rejected(dapp, provider):
    provider.claims_override = {"email": f"x@evil-{DOMAIN}"}
    assert oidc_login(dapp, "x")[1].status_code == 401
    provider.claims_override = {"email": f"x@{DOMAIN}.evil.io"}
    assert oidc_login(dapp, "x")[1].status_code == 401


def test_mfa_still_required(dapp, provider):
    provider.claims_override = {"amr": ["pwd"]}  # password only, no MFA
    assert oidc_login(dapp, "nomfa")[1].status_code == 401


def test_disabled_domain_user_blocked_and_session_ended(dapp):
    p = dapp.extensions["ssp"]
    bob, _ = oidc_login(dapp, "bob")
    assert bob.get("/dashboard").status_code == 200
    admin = Browser(dapp); admin.refresh_csrf()
    admin.post("/auth/dev-login", {"email": f"admin@{DOMAIN}"}); admin.email = f"admin@{DOMAIN}"; admin.refresh_csrf()
    stepup(admin)
    admin.post("/admin/access/status", {"email": f"bob@{DOMAIN}", "action": "disable"})
    assert bob.get("/dashboard").status_code == 302
    _, r = oidc_login(dapp, "bob")
    assert r.status_code == 403  # stays blocked: auto-provision never re-enables


def test_admin_can_promote_domain_user(dapp):
    p = dapp.extensions["ssp"]
    oidc_login(dapp, "carol")
    admin = Browser(dapp); admin.refresh_csrf()
    admin.post("/auth/dev-login", {"email": f"admin@{DOMAIN}"}); admin.email = f"admin@{DOMAIN}"; admin.refresh_csrf()
    stepup(admin)
    admin.post("/admin/access/grant", {"email": f"carol@{DOMAIN}", "role": "auditor", "justification": "quarterly audit"})
    carol, _ = oidc_login(dapp, "carol")
    assert carol.get("/admin/roles").status_code == 200 and carol.get("/secrets/new").status_code == 403


def test_expired_elevated_role_falls_back_to_user(dapp):
    p = dapp.extensions["ssp"]
    oidc_login(dapp, "dave")
    p.db.run("UPDATE app_access SET role='administrator', expires_at=? WHERE email=?", (time.time() - 1, f"dave@{DOMAIN}"))
    dave, r = oidc_login(dapp, "dave")
    assert r.status_code == 302
    assert p.db.one("SELECT role FROM app_access WHERE email=?", (f"dave@{DOMAIN}",))["role"] == "user"
    assert dave.get("/admin/access").status_code == 403


def test_managed_mode_still_default_deny(make_app):
    app = make_app(access_source="managed")
    _, r = oidc_login(app, "stranger")
    assert r.status_code == 403


def test_access_page_explains_domain_mode(dapp):
    admin = Browser(dapp); admin.refresh_csrf()
    admin.post("/auth/dev-login", {"email": f"admin@{DOMAIN}"}); admin.email = f"admin@{DOMAIN}"; admin.refresh_csrf()
    stepup(admin)
    assert "added here as a" in admin.get("/admin/access").get_data(as_text=True)


def test_shipped_configs_use_domain_mode():
    from ssd.paths import CONFIG_ROOT
    from ssd.portal.config import load_config
    cfg = load_config(CONFIG_ROOT / "portal-dev.toml")
    assert cfg.access_source == "domain" and cfg.auth.allowed_domains == ("example.com",)
