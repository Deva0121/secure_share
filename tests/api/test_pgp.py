from __future__ import annotations

import re

import pytest

from conftest import DOMAIN, Browser, grant, stepup

VALUE = "sealed-value-123"


@pytest.fixture
def papp(make_app):
    return make_app(pgp_mode="required")


def _login(app, local):
    p = app.extensions["ssp"]
    email = f"{local}@{DOMAIN}"
    grant(p, email)
    b = Browser(app)
    b.refresh_csrf()
    b.post("/auth/dev-login", {"email": email})
    b.email = email
    b.refresh_csrf()
    return b


def _create(b):
    return b.post("/secrets/new", {"name": "k", "type": "api_key", "value": VALUE, "recipients": f"bob@{DOMAIN}",
                                   "expires_minutes": "60", "view_seconds": "30", "one_time": "1"})


def test_required_mode_denies_without_recipient_key(papp):
    alice = _login(papp, "alice")
    r = _create(alice)
    assert r.status_code == 400 and "sealing key" in r.get_data(as_text=True)


def test_sealed_roundtrip_and_signature(papp):
    p = papp.extensions["ssp"]
    alice, bob = _login(papp, "alice"), _login(papp, "bob")
    stepup(bob)
    assert bob.post("/settings/keys/generate").status_code == 302
    r = _create(alice)
    assert r.status_code == 200
    sid = re.search(r'/secrets/([A-Za-z0-9_-]{43})"', r.get_data(as_text=True)).group(1)
    s = p.db.one("SELECT * FROM secrets WHERE id=?", (sid,))
    assert s["sealed"] == 1 and s["ciphertext"] is None  # no vault copy in required mode
    pkg = p.db.one("SELECT package FROM secret_packages WHERE secret_id=?", (sid,))["package"]
    assert VALUE.encode() not in pkg
    bob.post(f"/secrets/{sid}/request", {"justification": "deploying api"})
    rid = p.db.one("SELECT id FROM access_requests")["id"]
    alice.post(f"/secrets/{sid}/approve", {"request_id": rid})
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_tampered_package_rejected(papp):
    p = papp.extensions["ssp"]
    alice, bob = _login(papp, "alice"), _login(papp, "bob")
    p.pgp.generate(bob.email)
    sid = re.search(r'/secrets/([A-Za-z0-9_-]{43})"', _create(alice).get_data(as_text=True)).group(1)
    import json, base64
    pkg = json.loads(p.db.one("SELECT package FROM secret_packages")["package"])
    ct = bytearray(base64.b64decode(pkg["ct"]))
    ct[0] ^= 1
    pkg["ct"] = base64.b64encode(bytes(ct)).decode()
    p.db.run("UPDATE secret_packages SET package=?", (json.dumps(pkg).encode(),))
    p.db.run("UPDATE secrets SET require_approval=0")
    bob.post(f"/secrets/{sid}/request", {})
    assert VALUE not in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_prefer_mode_creates_missing_keys_and_seals(make_app):
    app = make_app(pgp_mode="prefer")
    p = app.extensions["ssp"]
    alice = _login(app, "alice")
    assert p.pgp.public(f"bob@{DOMAIN}") is None  # bob has never signed in
    assert _create(alice).status_code == 200
    s = p.db.one("SELECT * FROM secrets")
    assert s["sealed"] == 1 and s["ciphertext"] is None and s["wrapped_dek"] is None
    assert p.pgp.public(f"bob@{DOMAIN}") is not None


def test_prefer_mode_falls_back_to_vault_with_audit(make_app, monkeypatch):
    from ssd.portal.pgp import PgpError
    app = make_app(pgp_mode="prefer")
    p = app.extensions["ssp"]
    alice = _login(app, "alice")

    def broken(*a, **k):
        raise PgpError("no key")
    monkeypatch.setattr(p.pgp, "seal", broken)
    assert _create(alice).status_code == 200
    s = p.db.one("SELECT * FROM secrets")
    assert s["ciphertext"] is not None and s["sealed"] == 0
    assert p.audit.query(event="secret.pgp_fallback")
