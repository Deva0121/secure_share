from __future__ import annotations

import re
import time
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import DOMAIN, Browser, grant


def _start_oidc(b: Browser):
    r = b.get("/auth/start?next=/secrets/sent")
    assert r.status_code == 302
    state = parse_qs(urlparse(r.headers["Location"]).query)["state"][0]
    return state


def test_dev_login_404_unless_all_three_switches(make_app, monkeypatch):
    # switch 3 (env var) off
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "0")
    app = make_app()
    b = Browser(app)
    b.refresh_csrf()
    assert b.post("/auth/dev-login", {"email": f"admin@{DOMAIN}"}).status_code == 404
    assert "Developer sign-in" not in b.get("/login").get_data(as_text=True)
    # switch 2 (dev_login) off
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "1")
    app2 = make_app(dev_login=False)
    b2 = Browser(app2)
    b2.refresh_csrf()
    assert b2.post("/auth/dev-login", {"email": f"admin@{DOMAIN}"}).status_code == 404
    assert b2.post("/auth/dev-stepup", {}).status_code == 404


def test_dev_login_works_when_gated_open(login):
    b = login("admin")
    assert b.get("/dashboard").status_code == 200


def test_no_grant_means_denied(login):
    b = login("stranger", granted=False)
    assert b.email is None
    r = b.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_oidc_happy_path_and_session_cookie_flags(app, portal, provider):
    grant(portal, f"carol@{DOMAIN}")
    b = Browser(app)
    state = _start_oidc(b)
    assert provider.last_begin.get("prompt") is None
    r = b.get(f"/auth/callback?code=carol&state={state}")
    assert r.status_code == 302 and r.headers["Location"].endswith("/secrets/sent")
    cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("ssp_session=")][0]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Path=/" in cookie
    raw = cookie.split(";")[0].split("=", 1)[1]
    # DB stores only the hash of the session id
    assert portal.db.one("SELECT 1 FROM sessions WHERE id_hash=?", (raw,)) is None
    assert b.get("/dashboard").status_code == 200


def test_secure_cookie_and_host_prefix_on_https(make_app, portal, provider, tmp_path):
    app = make_app(public_origin="https://ss.ambaricloud.example")
    p = app.extensions["ssp"]
    grant(p, f"dan@{DOMAIN}")
    c = app.test_client()
    base = "https://ss.ambaricloud.example"
    r = c.get(base + "/auth/start")
    state = parse_qs(urlparse(r.headers["Location"]).query)["state"][0]
    r = c.get(base + f"/auth/callback?code=dan&state={state}")
    cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("__Host-ssp_session=")][0]
    assert "Secure" in cookie and "HttpOnly" in cookie
    assert "Strict-Transport-Security" in c.get(base + "/login").headers


def test_callback_state_mismatch_rejected(app, portal):
    grant(portal, f"carol@{DOMAIN}")
    b = Browser(app)
    _start_oidc(b)
    r = b.get("/auth/callback?code=carol&state=wrong")
    assert r.status_code == 400
    assert b.get("/dashboard").status_code == 302


def test_stray_callback_without_pending_is_ignored(app):
    r = app.test_client().get("/auth/callback?code=x&state=y")
    assert r.status_code == 400


def test_callback_state_is_single_use(app, portal):
    grant(portal, f"carol@{DOMAIN}")
    b = Browser(app)
    state = _start_oidc(b)
    assert b.get(f"/auth/callback?code=carol&state={state}").status_code == 302
    b2 = Browser(app)
    b2.c.set_cookie("ssp_oidc", "replayed")
    assert b2.get(f"/auth/callback?code=carol&state={state}").status_code == 400


def test_idp_error_and_bad_token_fail_closed(app, portal, provider):
    grant(portal, f"carol@{DOMAIN}")
    b = Browser(app)
    state = _start_oidc(b)
    assert b.get(f"/auth/callback?error=access_denied&state={state}").status_code == 400
    state = _start_oidc(b)
    provider.claims_override = {"email": f"carol@evil.example"}
    r = b.get(f"/auth/callback?code=carol&state={state}")
    assert r.status_code == 401
    assert "could not be completed" in r.get_data(as_text=True)
    assert "domain" not in r.get_data(as_text=True).lower()  # no reason leaked


def test_oidc_login_without_grant_shows_access_required(app, provider):
    b = Browser(app)
    state = _start_oidc(b)
    r = b.get(f"/auth/callback?code=nobody&state={state}")
    assert r.status_code == 403 and "Access required" in r.get_data(as_text=True)
    assert "nobody@" not in r.get_data(as_text=True)  # masked


def test_oid_binding_blocks_mailbox_reuse(app, portal, provider):
    grant(portal, f"eve@{DOMAIN}")
    b = Browser(app)
    state = _start_oidc(b)
    assert b.get(f"/auth/callback?code=eve&state={state}").status_code == 302
    provider.claims_override = {"sub": "different-directory-object"}
    b2 = Browser(app)
    state = _start_oidc(b2)
    assert b2.get(f"/auth/callback?code=eve&state={state}").status_code == 403


def test_new_login_gets_new_session_id(app, portal):
    grant(portal, f"carol@{DOMAIN}")
    b = Browser(app)
    s1 = _start_oidc(b)
    r1 = b.get(f"/auth/callback?code=carol&state={s1}")
    c1 = re.search(r"ssp_session=([^;]+)", r1.headers["Set-Cookie"]).group(1)
    s2 = _start_oidc(b)
    r2 = b.get(f"/auth/callback?code=carol&state={s2}")
    c2 = re.search(r"ssp_session=([^;]+)", [h for h in r2.headers.getlist("Set-Cookie") if "ssp_session=" in h][0]).group(1)
    assert c1 != c2
    assert portal.db.one("SELECT COUNT(*) n FROM sessions WHERE upn=?", (f"carol@{DOMAIN}",))["n"] == 1


def test_revoked_grant_ends_session(login, portal):
    admin = login("admin")
    bob = login("bob")
    assert bob.get("/dashboard").status_code == 200
    from conftest import stepup
    stepup(admin)
    r = admin.post("/admin/access/status", {"email": f"bob@{DOMAIN}", "action": "revoke"})
    assert r.status_code == 302
    assert bob.get("/dashboard").status_code == 302


def test_idle_and_absolute_expiry(login, portal):
    b = login("bob")
    portal.db.run("UPDATE sessions SET last_seen=? WHERE upn=?", (time.time() - 16 * 60, b.email))
    assert b.get("/dashboard").status_code == 302
    b = login("bob")
    portal.db.run("UPDATE sessions SET created_at=? WHERE upn=?", (time.time() - 9 * 3600, b.email))
    assert b.get("/dashboard").status_code == 302


def test_logout_destroys_session(login, portal):
    b = login("bob")
    r = b.post("/auth/logout")
    assert r.status_code == 302
    assert portal.db.one("SELECT 1 FROM sessions WHERE upn=?", (b.email,)) is None
    assert b.get("/dashboard").status_code == 302


def test_stepup_uses_prompt_login_max_age_zero(login, provider, portal, make_app, monkeypatch):
    # Non-dev session -> real IdP step-up
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "1")
    app = make_app()
    p = app.extensions["ssp"]
    grant(p, f"carol@{DOMAIN}", "administrator")
    b = Browser(app)
    s = parse_qs(urlparse(b.get("/auth/start").headers["Location"]).query)["state"][0]
    b.get(f"/auth/callback?code=carol&state={s}")
    p.db.run("UPDATE sessions SET auth_time=? WHERE upn=?", (time.time() - 3600, f"carol@{DOMAIN}"))
    r = b.get("/audit")
    assert r.status_code == 302 and "/auth/stepup" in r.headers["Location"]
    r = b.get(r.headers["Location"])
    assert r.status_code == 302
    assert provider.last_begin["prompt"] == "login" and provider.last_begin["max_age"] == 0
    state = provider.last_begin["state"]
    r = b.get(f"/auth/callback?code=carol&state={state}")
    assert r.status_code == 302 and r.headers["Location"].endswith("/audit")
    assert b.get("/audit").status_code == 200


def test_stepup_rejects_different_user(make_app, provider):
    app = make_app()
    p = app.extensions["ssp"]
    grant(p, f"carol@{DOMAIN}", "administrator")
    b = Browser(app)
    s = parse_qs(urlparse(b.get("/auth/start").headers["Location"]).query)["state"][0]
    b.get(f"/auth/callback?code=carol&state={s}")
    p.db.run("UPDATE sessions SET auth_time=0")
    b.get("/auth/stepup?next=/audit")
    provider.claims_override = {"sub": "someone-else"}
    r = b.get(f"/auth/callback?code=carol&state={provider.last_begin['state']}")
    assert r.status_code == 401


def test_open_redirect_blocked(login):
    b = Browser(login("bob").app)
    b.refresh_csrf()
    r = b.post("/auth/dev-login", {"email": f"bob@{DOMAIN}", "next": "//evil.example/x"})
    assert r.headers["Location"] == "/dashboard"
