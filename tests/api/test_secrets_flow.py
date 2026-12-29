from __future__ import annotations

import re
from html import unescape
import threading
import time

import pytest

from conftest import DOMAIN, actor_for, stepup
from ssd.portal.service import Forbidden, Gone, NotFound

VALUE = "Sup3r-S3cret-Value!xyz"


def create(b, **over):
    data = {"name": "Staging DB", "type": "password", "value": VALUE, "recipients": f"bob@{DOMAIN}",
            "expires_minutes": "60", "view_seconds": "30", "one_time": "1", "require_approval": "1"}
    data.update(over)
    r = b.post("/secrets/new", data)
    assert r.status_code == 200, r.get_data(as_text=True)[:500]
    html = r.get_data(as_text=True)
    sid = re.search(r'/secrets/([A-Za-z0-9_-]{43})"', html).group(1)
    pin = re.search(r'id="access-key">([^<]+)<', html)
    return sid, (unescape(pin.group(1)) if pin else None), html


def test_full_happy_path(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice)
    # recipient sees it, but GET never reveals or consumes
    d = bob.get(f"/secrets/{sid}").get_data(as_text=True)
    assert VALUE not in d and "Request access" in d
    assert bob.post(f"/secrets/{sid}/retrieve").status_code == 302  # no approval yet -> refused
    assert bob.post(f"/secrets/{sid}/request", {"justification": "Need it for INC-42"}).status_code == 302
    rid = portal.db.one("SELECT id FROM access_requests WHERE secret_id=?", (sid,))["id"]
    assert "Need it for INC-42" in alice.get("/approvals").get_data(as_text=True)
    assert alice.post(f"/secrets/{sid}/approve", {"request_id": rid}).status_code == 302
    r = bob.post(f"/secrets/{sid}/retrieve")
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and VALUE in html
    assert r.headers["Cache-Control"] == "no-store"
    assert 'http-equiv="refresh" content="30;' in html
    # second view of one-time secret refused
    r2 = bob.post(f"/secrets/{sid}/retrieve")
    assert VALUE not in r2.get_data(as_text=True)
    st = portal.db.one("SELECT status, ciphertext FROM secrets WHERE id=?", (sid,))
    assert st["status"] == "consumed" and st["ciphertext"] is None
    events = [e["event"] for e in portal.audit.query()]
    for ev in ("secret.create", "request.create", "request.approve", "secret.retrieve"):
        assert ev in events


def test_get_never_consumes(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="")
    bob.post(f"/secrets/{sid}/request", {"justification": ""})
    for _ in range(3):
        assert bob.get(f"/secrets/{sid}").status_code == 200
    assert portal.db.one("SELECT status FROM access_requests WHERE secret_id=?", (sid,))["status"] == "approved"
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_idor_non_recipient_gets_404(login, portal):
    alice, mallory = login("alice"), login("mallory")
    admin, auditor = login("admin"), login("aud", role="auditor")
    sid, _, _ = create(alice)
    for who in (mallory, admin):
        assert who.get(f"/secrets/{sid}").status_code == 404
        assert who.post(f"/secrets/{sid}/request", {"justification": "let me in pls"}).status_code == 404
        assert who.post(f"/secrets/{sid}/retrieve").status_code == 404
        assert who.post(f"/secrets/{sid}/revoke").status_code == 404
    # unknown id looks exactly the same as a forbidden one
    assert mallory.get("/secrets/" + "A" * 43).get_data() == mallory.get(f"/secrets/{sid}").get_data()
    # auditor has no secret permissions at all
    assert auditor.get(f"/secrets/{sid}").status_code == 403
    assert auditor.post(f"/secrets/{sid}/retrieve").status_code == 403


def test_only_owner_can_approve_no_admin_bypass(login, portal):
    alice, bob, admin = login("alice"), login("bob"), login("admin")
    sid, _, _ = create(alice)
    bob.post(f"/secrets/{sid}/request", {"justification": "rotating keys"})
    rid = portal.db.one("SELECT id FROM access_requests WHERE secret_id=?", (sid,))["id"]
    assert admin.post(f"/secrets/{sid}/approve", {"request_id": rid}).status_code == 404
    assert bob.post(f"/secrets/{sid}/approve", {"request_id": rid}).status_code == 404  # self-approval
    assert portal.db.one("SELECT status FROM access_requests WHERE id=?", (rid,))["status"] == "pending"


def test_justification_required_when_approval_needed(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice)
    bob.post(f"/secrets/{sid}/request", {"justification": "x"})
    assert portal.db.one("SELECT COUNT(*) n FROM access_requests")["n"] == 0


def test_concurrent_one_time_retrieve_succeeds_exactly_once(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="")
    bob.post(f"/secrets/{sid}/request", {})
    actor = actor_for(portal, bob.email)
    results: list[str] = []
    barrier = threading.Barrier(8)

    def worker():
        barrier.wait()
        try:
            portal.secrets.retrieve(actor, sid)
            results.append("ok")
        except (Forbidden, Gone, NotFound):
            results.append("denied")

    ts = [threading.Thread(target=worker) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert results.count("ok") == 1 and results.count("denied") == 7


def test_multi_view_secret_until_grant_expires(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="", one_time="")
    bob.post(f"/secrets/{sid}/request", {})
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)
    portal.db.run("UPDATE access_requests SET grant_expires_at=?", (time.time() - 1,))
    assert VALUE not in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_pin_backoff_and_lockout(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, pin, html = create(alice, require_approval="", generate_pin="1")
    assert pin and len(pin) == 40
    bob.post(f"/secrets/{sid}/request", {})
    assert bob.post(f"/secrets/{sid}/retrieve").status_code == 302  # PIN first
    wrong = pin[:-1]
    bob.post(f"/secrets/{sid}/unlock", {"pin": wrong})
    rq = portal.db.one("SELECT * FROM access_requests WHERE secret_id=?", (sid,))
    assert rq["pin_failures"] == 1 and rq["pin_locked_until"] > time.time()
    # still inside backoff: even the right PIN is refused
    bob.post(f"/secrets/{sid}/unlock", {"pin": pin})
    assert portal.db.one("SELECT unlocked FROM access_requests WHERE secret_id=?", (sid,))["unlocked"] == 0
    for i in range(2, 6):
        portal.db.run("UPDATE access_requests SET pin_locked_until=0")
        bob.post(f"/secrets/{sid}/unlock", {"pin": wrong})
        delay = portal.db.one("SELECT pin_locked_until FROM access_requests")["pin_locked_until"] - time.time()
        assert delay <= min(300, 2 ** (i - 1)) + 1
    rq = portal.db.one("SELECT * FROM access_requests WHERE secret_id=?", (sid,))
    assert rq["status"] == "locked"
    portal.db.run("UPDATE access_requests SET pin_locked_until=0")
    bob.post(f"/secrets/{sid}/unlock", {"pin": pin})
    assert VALUE not in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_correct_pin_unlocks(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, key, _ = create(alice, require_approval="", generate_pin="1")
    bob.post(f"/secrets/{sid}/request", {})
    bob.post(f"/secrets/{sid}/unlock", {"pin": f" {key[:20]}\r\n{key[20:]} "})  # line breaks from an email don't matter
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_revoke_kills_pending_requests_and_destroys(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice)
    bob.post(f"/secrets/{sid}/request", {"justification": "need it now"})
    assert alice.post(f"/secrets/{sid}/revoke").status_code == 302
    assert portal.db.one("SELECT status FROM access_requests")["status"] == "cancelled"
    s = portal.db.one("SELECT * FROM secrets WHERE id=?", (sid,))
    assert s["status"] == "revoked" and s["ciphertext"] is None and s["wrapped_dek"] is None
    assert VALUE not in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_expiry_destroys(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="")
    portal.db.run("UPDATE secrets SET expires_at=?", (time.time() - 1,))
    assert portal.secrets.expire_tick() == 1
    assert portal.db.one("SELECT ciphertext FROM secrets")["ciphertext"] is None


def test_fresh_auth_required(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="", require_fresh_auth="1")
    bob.post(f"/secrets/{sid}/request", {})
    portal.db.run("UPDATE sessions SET auth_time=? WHERE upn=?", (time.time() - 3600, bob.email))
    r = bob.post(f"/secrets/{sid}/retrieve")
    assert r.status_code == 302 and "/auth/stepup" in r.headers["Location"]
    stepup(bob)
    assert VALUE in bob.post(f"/secrets/{sid}/retrieve").get_data(as_text=True)


def test_copied_after_window_is_410_and_disallowed_is_403(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="", allow_copy="1", one_time="")
    bob.post(f"/secrets/{sid}/request", {})
    bob.post(f"/secrets/{sid}/retrieve")
    h = {"X-CSRF-Token": bob.csrf}
    assert bob.c.post(f"/secrets/{sid}/copied", headers=h).status_code == 200
    portal.db.run("UPDATE access_requests SET view_ends_at=?", (time.time() - 1,))
    assert bob.c.post(f"/secrets/{sid}/copied", headers=h).status_code == 410
    sid2, _, _ = create(alice, require_approval="", allow_copy="")
    bob.post(f"/secrets/{sid2}/request", {})
    bob.post(f"/secrets/{sid2}/retrieve")
    assert bob.c.post(f"/secrets/{sid2}/copied", headers=h).status_code == 403


def test_lock_closes_view(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="", one_time="")
    bob.post(f"/secrets/{sid}/request", {})
    bob.post(f"/secrets/{sid}/retrieve")
    r = bob.post(f"/secrets/{sid}/lock")
    assert r.status_code == 302 and "closed=1" in r.headers["Location"]
    assert portal.db.one("SELECT view_ends_at FROM access_requests")["view_ends_at"] <= time.time()


def test_tampered_ciphertext_denied(login, portal):
    alice, bob = login("alice"), login("bob")
    sid, _, _ = create(alice, require_approval="")
    ct = bytearray(portal.db.one("SELECT ciphertext FROM secrets")["ciphertext"])
    ct[-1] ^= 1
    portal.db.run("UPDATE secrets SET ciphertext=?", (bytes(ct),))
    bob.post(f"/secrets/{sid}/request", {})
    r = bob.post(f"/secrets/{sid}/retrieve")
    assert r.status_code == 302 and VALUE not in r.get_data(as_text=True)
    assert portal.audit.query(event="secret.retrieve")[0]["outcome"] == "denied"


@pytest.mark.parametrize("over", [
    {"recipients": "x@evil.example"}, {"recipients": "alice@gmail.com"}, {"recipients": ""},
    {"expires_minutes": "999"}, {"view_seconds": "7"}, {"type": "bogus"}, {"value": ""}, {"pin": "12ab"}, {"pin": "482913"},
    {"name": ""},
])
def test_create_validation(login, portal, over):
    alice = login("alice")
    data = {"name": "n", "type": "password", "value": VALUE, "recipients": f"bob@{DOMAIN}",
            "expires_minutes": "60", "view_seconds": "30"}
    data.update(over)
    r = alice.post("/secrets/new", data)
    assert r.status_code == 400
    assert VALUE not in r.get_data(as_text=True)  # value never echoed back
    assert portal.db.one("SELECT COUNT(*) n FROM secrets")["n"] == 0


def test_required_sealing_denies_when_key_missing_and_works_with_key(make_app, login, monkeypatch):
    pass  # covered in test_pgp.py with an app configured for pgp_mode=required


def test_an_issued_key_is_never_issued_again(login, portal, monkeypatch):
    from ssd.portal import secrets as mod
    alice = login("alice")
    _, first, _ = create(alice, generate_pin="1")
    fresh = mod.generate_access_key()
    draws = iter([first, first, fresh])
    monkeypatch.setattr(mod, "generate_access_key", lambda: next(draws))
    assert create(alice, generate_pin="1")[1] == fresh
    assert first not in str(portal.db.all("SELECT * FROM issued_keys"))


def test_secrets_can_last_six_hours_and_no_longer(login, portal):
    alice = login("alice")
    page = alice.get("/secrets/new").get_data(as_text=True)
    assert '<option value="360">6 hours</option>' in page and '<option value="60" selected>1 hour</option>' in page
    sid, _, _ = create(alice, expires_minutes="360")
    s = portal.db.one("SELECT created_at, expires_at FROM secrets WHERE id=?", (sid,))
    assert s["expires_at"] - s["created_at"] == 6 * 3600
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": VALUE, "recipients": f"bob@{DOMAIN}",
                                    "expires_minutes": "361", "view_seconds": "30"})
    assert r.status_code == 400


def test_an_access_key_is_asked_for_unless_unticked(login):
    assert 'name="generate_pin" value="1" checked' in login("alice").get("/secrets/new").get_data(as_text=True)
