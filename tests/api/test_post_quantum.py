"""Hybrid post-quantum sealing: X25519 + ML-KEM-768, signed with Ed25519 + ML-DSA-65."""
from __future__ import annotations

import base64
import io
import json
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

from conftest import DOMAIN, raw_config
from ssd.crypto import CryptoError
from ssd.keystore import KeyStore, MemoryKeyring
from ssd.portal import pgp as pgp_mod
from ssd.portal.app import create_app
from ssd.portal.config import parse_config
from ssd.portal.db import PortalDB
from ssd.portal.pgp import PgpService

A, B, C = f"alice@{DOMAIN}", f"bob@{DOMAIN}", f"carol@{DOMAIN}"


@pytest.fixture
def svc(tmp_path):
    s = PgpService(PortalDB(tmp_path / "p.sqlite3"), KeyStore("t", MemoryKeyring()), 365)
    for e in (A, B, C):
        s.generate(e)
    return s


def test_roundtrip_and_sizes_match_fips_parameters(svc):
    pkg = svc.seal("id1", A, B, b"hunter2")
    assert b"hunter2" not in pkg and svc.open("id1", A, B, pkg) == b"hunter2"
    d, k = json.loads(pkg), svc.public(B)
    assert (len(k.mlkem), len(k.mldsa)) == (1184, 1952)
    assert (len(base64.b64decode(d["kem"])), len(base64.b64decode(d["sig_pq"]))) == (1088, 3309)


@pytest.mark.parametrize("field", ["meta", "eph", "kem", "ct", "sig", "sig_pq"])
def test_every_field_is_authenticated(svc, field):
    d = json.loads(svc.seal("id1", A, B, b"v"))
    raw = bytearray(base64.b64decode(d[field]))
    raw[len(raw) // 2] ^= 1
    d[field] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(CryptoError):
        svc.open("id1", A, B, json.dumps(d).encode())


def test_package_is_bound_to_use_object_and_recipient(svc):
    pkg = svc.seal("id1", A, B, b"v")
    for args, use in ((("id2", A, B), "secret"), (("id1", A, C), "secret"), (("id1", C, B), "secret"),
                      (("id1", A, B), "file")):
        with pytest.raises(CryptoError):
            svc.open(*args, pkg, use=use)


@pytest.mark.parametrize("missing", ["kem", "sig_pq", "sig"])
def test_classical_only_package_rejected(svc, missing):
    d = json.loads(svc.seal("id1", A, B, b"v"))
    del d[missing]
    with pytest.raises(CryptoError):
        svc.open("id1", A, B, json.dumps(d).encode())


@pytest.mark.parametrize("lost", ["mlkem768", "x25519"])
def test_both_shared_secrets_are_needed(svc, lost):
    """Knowing only one of the recipient's two private keys must not open the package."""
    pkg = svc.seal("id1", A, B, b"v")
    mine, other = json.loads(svc.ks.get_secret(f"pgp:{B}")), json.loads(svc.ks.get_secret(f"pgp:{C}"))
    mine[lost] = other[lost]
    svc.ks.set_secret(f"pgp:{B}", json.dumps(mine))
    with pytest.raises(CryptoError):
        svc.open("id1", A, B, pkg)


def test_signature_from_another_pq_key_rejected(svc):
    d = json.loads(svc.seal("id1", A, B, b"v"))
    parts = [base64.b64decode(d[k]) for k in ("meta", "eph", "kem", "ct")]
    forged = mldsa.MLDSA65PrivateKey.generate().sign(pgp_mod._frame(pgp_mod.SIG_CONTEXT, *parts), pgp_mod.SIG_CONTEXT)
    d["sig_pq"] = base64.b64encode(forged).decode()
    with pytest.raises(CryptoError):
        svc.open("id1", A, B, json.dumps(d).encode())


def test_private_keys_fit_windows_credential_manager(svc):
    blob = svc.ks.get_secret(f"pgp:{A}")
    assert len(blob.encode("utf-16-le")) < 2560


def test_library_supports_the_nist_algorithms():
    assert pgp_mod.pq_available()
    ss, ct = (k := mlkem.MLKEM768PrivateKey.generate()).public_key().encapsulate()
    assert k.decapsulate(ct) == ss


def test_database_from_before_post_quantum_is_upgraded(tmp_path):
    path = tmp_path / "old.sqlite3"
    con = sqlite3.connect(path)
    con.executescript("""
      CREATE TABLE pgp_keys (email TEXT PRIMARY KEY, x25519_pub BLOB NOT NULL, ed25519_pub BLOB NOT NULL,
        fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
      CREATE TABLE files (id TEXT PRIMARY KEY, owner_oid TEXT NOT NULL, owner_email TEXT NOT NULL,
        filename TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL, wrapped_dek BLOB, storage_name TEXT,
        created_at REAL NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL, scan_verdict TEXT NOT NULL);
      INSERT INTO pgp_keys VALUES ('old@gmail.com', x'00', x'00', 'f', 0, 9999999999);""")
    con.close()
    db = PortalDB(path)
    db = PortalDB(path)  # running it twice is harmless
    s = PgpService(db, KeyStore("t", MemoryKeyring()), 365)
    s.ks.set_secret("pgp:old@gmail.com", "{}")
    assert s.public("old@gmail.com") is None  # classical-only keys are not used
    assert s.ensure("old@gmail.com").mlkem
    assert db.all("SELECT sealed FROM files") == []


@pytest.mark.parametrize("mode", ["prefer", "required", "off"])
def test_file_key_is_sealed_and_downloads(make_app, mode):
    from test_pgp import _login
    app = make_app(pgp_mode=mode)
    p = app.extensions["ssp"]
    alice, bob = _login(app, "alice"), _login(app, "bob")
    data = b"network diagram" * 100000

    def upload():
        return alice.post("/files/upload", {"files": (io.BytesIO(data), "n.pdf"), "recipients": B,
                                            "expires_hours": "24"}, content_type="multipart/form-data")
    upload()
    if mode == "required":
        assert p.db.one("SELECT COUNT(*) n FROM files")["n"] == 0  # bob has no key yet
        p.pgp.generate(B)
        upload()
    f = p.db.one("SELECT * FROM files")
    sealed = mode != "off"
    assert bool(f["sealed"]) is sealed and (f["wrapped_dek"] is None) is sealed
    r = bob.post(f"/files/{f['id']}/download")
    assert r.status_code == 200 and r.get_data() == data
    if sealed:
        pkg = json.loads(p.db.one("SELECT package FROM file_packages")["package"])
        pkg["kem"] = pkg["kem"][:-8] + "AAAAAAA="
        p.db.run("UPDATE file_packages SET package=?", (json.dumps(pkg).encode(),))
        assert bob.post(f"/files/{f['id']}/download").status_code == 410
    alice.post(f"/files/{f['id']}/revoke")
    assert p.db.one("SELECT COUNT(*) n FROM file_packages")["n"] == 0


def test_sealed_items_survive_a_restart(tmp_path, provider):
    ring = MemoryKeyring()  # stands in for the OS keystore, which outlives the process
    cfg = parse_config(raw_config(tmp_path, pgp_mode="prefer"))
    p1 = create_app(cfg, provider=provider, keyring_backend=ring).extensions["ssp"]
    p1.pgp.ensure(A), p1.pgp.ensure(B)
    pkg = p1.pgp.seal("id1", A, B, b"still here")
    p2 = create_app(cfg, provider=provider, keyring_backend=ring).extensions["ssp"]
    assert p2.pgp.open("id1", A, B, pkg) == b"still here" and p2.audit.verify_chain()[0]
