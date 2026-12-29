from __future__ import annotations

import logging
import re
from html import unescape
import socket
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import DOMAIN, Browser


def test_security_headers_present(app):
    r = app.test_client().get("/login")
    h = r.headers
    csp = h["Content-Security-Policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "no-referrer"
    assert h["X-Frame-Options"] == "DENY"
    assert h["Cache-Control"] == "no-store"
    assert "Server" not in h


def test_bad_host_rejected(app):
    r = app.test_client().get("/login", headers={"Host": "evil.example"})
    assert r.status_code == 400


def test_unknown_route_and_wrong_method_are_generic_404(login):
    b = login("bob")
    a = b.get("/nope")
    m = b.c.put("/dashboard")
    assert a.status_code == 404 and m.status_code == 404
    assert "Traceback" not in a.get_data(as_text=True)


def test_csrf_required_on_every_post(login, portal):
    b = login("bob")
    assert b.post("/secrets/new", {"name": "x"}, csrf=False).status_code == 400
    assert b.post("/secrets/new", {"name": "x", "csrf_token": "forged"}, csrf=False).status_code == 400
    assert b.post("/auth/logout", csrf=False).status_code == 400
    assert portal.audit.query(event="http.csrf")[0]["outcome"] == "denied"
    anon = Browser(b.app)
    assert anon.post("/auth/dev-login", {"email": f"bob@{DOMAIN}"}, csrf=False).status_code == 400


def test_rate_limit(make_app):
    app = make_app(requests_per_minute=5)
    c = app.test_client()
    codes = [c.get("/login").status_code for _ in range(8)]
    assert codes.count(429) >= 3
    r = c.get("/login")
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0


def test_static_extension_allowlist(app):
    c = app.test_client()
    assert c.get("/ui/styles/base.css").status_code == 200
    assert c.get("/ui/scripts/base.js").status_code == 200
    assert c.get("/ui/styles/../pages/auth/login.html").status_code == 404
    assert c.get("/ui/scripts/../../pyproject.toml").status_code == 404
    assert c.get("/ui/other/base.css").status_code == 404


def test_no_secret_in_db_logs_audit_or_urls(login, portal, caplog, tmp_path):
    caplog.set_level(logging.DEBUG)
    alice, bob = login("alice"), login("bob")
    secret = "PlaintextNeverStored-42"
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": secret, "recipients": bob.email,
                                    "expires_minutes": "60", "view_seconds": "30", "generate_pin": "1"})
    page = r.get_data(as_text=True)
    sid = re.search(r'/secrets/([A-Za-z0-9_-]{43})"', page).group(1)
    key = unescape(re.search(r'id="access-key">([^<]+)<', page).group(1))
    assert len(key) == 40
    for name in ("portal.sqlite3", "audit.sqlite3"):
        for f in Path(portal.cfg.data_dir).glob(name + "*"):
            data = f.read_bytes()
            assert secret.encode() not in data, f
            assert key.encode() not in data, f
    assert secret not in caplog.text and key not in caplog.text
    for e in portal.audit.query():
        assert secret not in str(e) and key not in str(e)
    # flash cookie never carries the PIN or value
    for ck in alice.c._cookies.values():
        assert secret not in ck.value and key not in ck.value


def test_error_pages_do_not_leak_exceptions(app, login, monkeypatch, portal):
    b = login("bob")
    monkeypatch.setattr(portal.secrets, "counts", lambda a: 1 / 0)
    r = b.get("/dashboard")
    assert r.status_code == 500 and "ZeroDivision" not in r.get_data(as_text=True)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_live_waitress_strips_server_header(make_app):
    from waitress.server import create_server
    port = _free_port()
    app = make_app(public_origin=f"http://127.0.0.1:{port}", port=port)
    srv = create_server(app, host="127.0.0.1", port=port, ident="")
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    try:
        for _ in range(50):
            try:
                resp = urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=2)
                break
            except OSError:
                time.sleep(0.05)
        assert resp.status == 200
        assert resp.headers.get("Server") is None
        assert "unsafe-inline" not in resp.headers["Content-Security-Policy"]
        resp.read()
        resp.close()
    finally:
        time.sleep(0.2)
        srv.close()
