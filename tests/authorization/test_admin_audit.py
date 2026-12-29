from __future__ import annotations

import csv
import io
import re
from html import unescape
import time
import zipfile

import pytest

from conftest import DOMAIN, stepup
from ssd.auth.rbac import ROLE_PERMISSIONS, Permission, Role


def test_role_matrix_invariants():
    assert not (ROLE_PERMISSIONS[Role.AUDITOR] & {Permission.REQUEST_SECRET, Permission.CREATE_SECRET,
                                                  Permission.RECEIVE_FILES, Permission.GRANT_ACCESS})
    assert Permission.GRANT_ACCESS not in ROLE_PERMISSIONS[Role.USER]
    assert Permission.VIEW_AUDIT not in ROLE_PERMISSIONS[Role.USER]


@pytest.mark.parametrize("url", ["/audit", "/admin/access", "/admin/access/history", "/admin/security",
                                 "/admin/roles", "/audit/events/1"])
def test_standard_user_cannot_open_admin_pages(login, url):
    assert login("bob").get(url).status_code == 403


@pytest.mark.parametrize("url,data", [
    ("/admin/access/grant", {"email": f"x@{DOMAIN}", "role": "administrator", "justification": "please"}),
    ("/admin/access/status", {"email": f"admin@{DOMAIN}", "action": "revoke"}),
    ("/audit/export", {"format": "csv"}),
])
def test_standard_user_cannot_call_admin_ops(login, portal, url, data):
    b = login("bob")
    assert b.post(url, data).status_code == 403
    assert portal.db.one("SELECT COUNT(*) n FROM app_access WHERE email=?", (f"x@{DOMAIN}",))["n"] == 0


def test_auditor_read_only(login, portal):
    aud = login("aud", role="auditor")
    stepup(aud)
    assert aud.get("/audit").status_code == 200
    assert aud.get("/admin/roles").status_code == 200
    assert aud.get("/admin/access").status_code == 403
    assert aud.post("/admin/access/grant", {"email": f"x@{DOMAIN}", "role": "user", "justification": "abcde"}).status_code == 403
    assert aud.get("/secrets/new").status_code == 403
    assert aud.get("/files").status_code == 403


def test_audit_requires_stepup(login, portal):
    admin = login("admin")
    portal.db.run("UPDATE sessions SET auth_time=? WHERE upn=?", (time.time() - 3600, admin.email))
    r = admin.get("/audit")
    assert r.status_code == 302 and "/auth/stepup" in r.headers["Location"]
    stepup(admin)
    assert admin.get("/audit").status_code == 200


def test_admin_grant_requires_stepup_and_is_audited(login, portal):
    admin = login("admin")
    portal.db.run("UPDATE sessions SET auth_time=0 WHERE upn=?", (admin.email,))
    r = admin.post("/admin/access/grant", {"email": f"new@{DOMAIN}", "role": "user", "justification": "new joiner"})
    assert "/auth/stepup" in r.headers["Location"]
    assert portal.db.one("SELECT 1 FROM app_access WHERE email=?", (f"new@{DOMAIN}",)) is None
    stepup(admin)
    admin.post("/admin/access/grant", {"email": f"new@{DOMAIN}", "role": "user", "justification": "new joiner",
                                       "ticket": "REQ-1"})
    assert portal.db.one("SELECT role FROM app_access WHERE email=?", (f"new@{DOMAIN}",))["role"] == "user"
    assert portal.audit.query(event="access.grant")[0]["outcome"] == "success"
    assert portal.db.one("SELECT COUNT(*) n FROM access_history WHERE email=?", (f"new@{DOMAIN}",))["n"] == 1


def test_role_change_ends_target_sessions(login, portal):
    admin, bob = login("admin"), login("bob")
    stepup(admin)
    admin.post("/admin/access/grant", {"email": bob.email, "role": "auditor", "justification": "moving to audit"})
    assert bob.get("/dashboard").status_code == 302


def test_cannot_remove_last_admin_or_self(login, portal):
    admin = login("admin")
    stepup(admin)
    admin.post("/admin/access/status", {"email": admin.email, "action": "revoke"})
    assert portal.db.one("SELECT status FROM app_access WHERE email=?", (admin.email,))["status"] == "active"


def test_grant_validation(login, portal):
    admin = login("admin")
    stepup(admin)
    for data in ({"email": "x@evil.example", "role": "user", "justification": "valid reason"},
                 {"email": f"x@{DOMAIN}", "role": "root", "justification": "valid reason"},
                 {"email": f"x@{DOMAIN}", "role": "user", "justification": "no"}):
        admin.post("/admin/access/grant", data)
    assert portal.db.one("SELECT COUNT(*) n FROM app_access WHERE email LIKE 'x@%'")["n"] == 0


def test_exports_contain_no_secret_values(login, portal):
    alice, bob, admin = login("alice"), login("bob"), login("admin")
    secret = "VeryS3cretExportCheck"
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": secret, "recipients": bob.email,
                                    "expires_minutes": "60", "view_seconds": "30", "generate_pin": "1"})
    key = unescape(re.search(r'id="access-key">([^<]+)<', r.get_data(as_text=True)).group(1)).encode()
    stepup(admin)
    for fmt in ("csv", "xlsx", "pdf"):
        r = admin.post("/audit/export", {"format": fmt})
        assert r.status_code == 200
        blob = r.data
        if fmt == "xlsx":
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                blob = b"".join(z.read(n) for n in z.namelist())
        assert secret.encode() not in blob and key not in blob
        if fmt == "csv":
            rows = list(csv.reader(io.StringIO(r.data.decode("utf-8-sig"))))
            assert rows[0][0] == "id" and any("secret.create" in row for row in rows)
        if fmt == "pdf":
            assert blob.startswith(b"%PDF-1.4") and blob.rstrip().endswith(b"%%EOF")


def test_csv_formula_injection_neutralised():
    from ssd.portal.reports import to_csv
    out = to_csv([["1", "t", "=cmd|' /C calc'!A0", "ok", "", "", "{}", "m"]]).decode("utf-8-sig")
    assert ",'=cmd" in out


def test_chain_banner_reports_tamper(login, portal):
    import sqlite3
    admin = login("admin")
    stepup(admin)
    with sqlite3.connect(portal.audit.path) as c:
        c.execute("UPDATE audit SET outcome='tampered' WHERE id=1")
    html = admin.get("/audit").get_data(as_text=True)
    assert "Integrity failure" in html


def test_local_os_admin_is_irrelevant(login, monkeypatch):
    import os
    if hasattr(os, "geteuid"):
        monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert login("bob").get("/admin/access").status_code == 403
