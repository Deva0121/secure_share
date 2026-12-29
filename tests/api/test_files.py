from __future__ import annotations

import io
from pathlib import Path

import pytest

from conftest import DOMAIN
from ssd.portal.files import safe_join, sanitize_filename
from ssd.portal.scanner import TEST_MARKER, UNKNOWN, DefenderScanner, Scan
from ssd.portal.service import Invalid


def upload(b, name="report.txt", content=b"hello world", recipients=f"bob@{DOMAIN}", hours="24"):
    return b.post("/files/upload", {"recipients": recipients, "expires_hours": hours,
                                    "files": (io.BytesIO(content), name)}, content_type="multipart/form-data")


def test_upload_scan_encrypt_and_recipient_download(login, portal):
    alice, bob = login("alice"), login("bob")
    content = b"quarterly numbers " * 1000
    assert upload(alice, content=content).status_code == 302
    f = portal.db.one("SELECT * FROM files")
    assert f["status"] == "active" and f["scan_verdict"] == "clean"
    stored = (Path(portal.cfg.data_dir) / "storage" / f["storage_name"]).read_bytes()
    assert b"quarterly numbers" not in stored
    assert list((Path(portal.cfg.data_dir) / "quarantine").iterdir()) == []
    r = bob.post(f"/files/{f['id']}/download")
    assert r.status_code == 200 and r.data == content
    assert "attachment" in r.headers["Content-Disposition"]
    assert r.headers["Cache-Control"] == "no-store"


def test_infected_file_rejected(login, portal):
    alice = login("alice")
    upload(alice, content=TEST_MARKER)
    assert portal.db.one("SELECT COUNT(*) n FROM files")["n"] == 0
    assert portal.audit.query(event="file.scan")[0]["outcome"] == "denied"
    assert list((Path(portal.cfg.data_dir) / "quarantine").iterdir()) == []


def test_unknown_verdict_rejected(login, portal, monkeypatch):
    alice = login("alice")
    monkeypatch.setattr(portal.files.scanner, "scan_file", lambda p: Scan(UNKNOWN))
    upload(alice)
    assert portal.db.one("SELECT COUNT(*) n FROM files")["n"] == 0


def test_defender_missing_binary_is_unknown(tmp_path):
    s = DefenderScanner(str(tmp_path / "nope.exe"))
    f = tmp_path / "x"
    f.write_bytes(b"x")
    assert s.scan_file(f).verdict == UNKNOWN and not s.available()


def test_non_recipient_and_owner_download_404(login, portal):
    alice, mallory = login("alice"), login("mallory")
    upload(alice)
    fid = portal.db.one("SELECT id FROM files")["id"]
    assert mallory.post(f"/files/{fid}/download").status_code == 404
    assert alice.post(f"/files/{fid}/download").status_code == 404  # named recipients only
    assert login("aud", role="auditor").post(f"/files/{fid}/download").status_code == 403


def test_revoke_deletes_ciphertext(login, portal):
    alice, bob = login("alice"), login("bob")
    upload(alice)
    f = portal.db.one("SELECT * FROM files")
    path = Path(portal.cfg.data_dir) / "storage" / f["storage_name"]
    assert alice.post(f"/files/{f['id']}/revoke").status_code == 302
    assert not path.exists()
    assert bob.post(f"/files/{f['id']}/download").status_code == 410


def test_tampered_file_refused(login, portal):
    alice, bob = login("alice"), login("bob")
    upload(alice, content=b"x" * 5000)
    f = portal.db.one("SELECT * FROM files")
    path = Path(portal.cfg.data_dir) / "storage" / f["storage_name"]
    raw = bytearray(path.read_bytes())
    raw[-3] ^= 1
    path.write_bytes(bytes(raw))
    assert bob.post(f"/files/{f['id']}/download").status_code == 410


def test_size_limit(login, portal):
    alice = login("alice")
    upload(alice, content=b"x" * (portal.cfg.max_file_bytes + 1))
    assert portal.db.one("SELECT COUNT(*) n FROM files")["n"] == 0


@pytest.mark.parametrize("raw,expect", [
    ("../../etc/passwd", "passwd"), ("..\\..\\boot.ini", "boot.ini"), ("CON.txt", "file_CON.txt"),
    ("a<b>c.txt", "a_b_c.txt"), ("", "file_"), ("ok name.pdf", "ok name.pdf"),
])
def test_sanitize_filename(raw, expect):
    assert sanitize_filename(raw) == expect


def test_safe_join_blocks_traversal(tmp_path):
    with pytest.raises(Invalid):
        safe_join(tmp_path, "../x")
    with pytest.raises(Invalid):
        safe_join(tmp_path, "a/b")


def test_expiry_deletes(login, portal):
    import time
    alice = login("alice")
    upload(alice)
    f = portal.db.one("SELECT * FROM files")
    portal.db.run("UPDATE files SET expires_at=?", (time.time() - 1,))
    assert portal.files.expire_tick() == 1
    assert not (Path(portal.cfg.data_dir) / "storage" / f["storage_name"]).exists()
