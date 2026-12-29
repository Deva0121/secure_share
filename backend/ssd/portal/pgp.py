"""Hybrid post-quantum sealing, per recipient.

Key agreement: X25519 + ML-KEM-768 (FIPS 203), combined with HKDF-SHA256.
Encryption:    AES-256-GCM.
Signatures:    Ed25519 + ML-DSA-65 (FIPS 204). Both must verify.

An attacker has to break the classical AND the post-quantum algorithm to open or forge a package.
Private keys are stored as seeds in the server's OS keystore, so this is not end-to-end encryption.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import threading
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..crypto import CryptoError, aes_gcm_decrypt, aes_gcm_encrypt
from ..keystore import KeyStore
from .db import PortalDB

KEYRING_SERVICE = "AmbariCloudSecureShare.OpenPGP"
VERSION = 3
SUITE = "X25519+ML-KEM-768/HKDF-SHA256/AES-256-GCM/Ed25519+ML-DSA-65"
SUITE_LABEL = "X25519 + ML-KEM-768, signed with Ed25519 + ML-DSA-65"
HKDF_INFO = b"SecureShare-hybrid-seal-v3"
SIG_CONTEXT = b"SecureShare-package-v3"
_RAW = serialization.Encoding.Raw
_PUB = serialization.PublicFormat.Raw


class PgpError(Exception):
    pass


@dataclass(frozen=True)
class PublicKeys:
    email: str
    x25519: bytes
    ed25519: bytes
    mlkem: bytes
    mldsa: bytes
    fingerprint: str
    expires_at: float


@dataclass(frozen=True)
class _PrivateKeys:
    x25519: X25519PrivateKey
    ed25519: Ed25519PrivateKey
    mlkem: MLKEM768PrivateKey
    mldsa: MLDSA65PrivateKey


def _frame(*parts: bytes) -> bytes:
    """Length-prefixed concatenation, so field boundaries can't be shifted."""
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def fingerprint(x_pub: bytes, ed_pub: bytes, kem_pub: bytes, dsa_pub: bytes) -> str:
    return hashlib.sha256(_frame(x_pub, ed_pub, kem_pub, dsa_pub)).hexdigest()


def pq_available() -> bool:
    try:
        MLKEM768PrivateKey.generate()
        MLDSA65PrivateKey.generate()
        return True
    except UnsupportedAlgorithm:
        return False


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class PgpService:
    def __init__(self, db: PortalDB, keystore: KeyStore, key_days: int) -> None:
        self.db, self.ks, self.key_days = db, keystore, key_days
        self._lock = threading.RLock()

    # ---- keys ------------------------------------------------------------------------------
    def generate(self, email: str) -> PublicKeys:
        x, ed = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        kem, dsa = MLKEM768PrivateKey.generate(), MLDSA65PrivateKey.generate()
        xp = x.public_key().public_bytes(_RAW, _PUB)
        ep = ed.public_key().public_bytes(_RAW, _PUB)
        kp, dp = kem.public_key().public_bytes_raw(), dsa.public_key().public_bytes_raw()
        # Seeds only (32-64 bytes each): Windows Credential Manager limits the size of an entry.
        blob = json.dumps({"v": VERSION, "x25519": _b64(x.private_bytes_raw()),
                           "ed25519": _b64(ed.private_bytes_raw()), "mlkem768": _b64(kem.private_bytes_raw()),
                           "mldsa65": _b64(dsa.private_bytes_raw())})
        now = time.time()
        fp = fingerprint(xp, ep, kp, dp)
        exp = now + self.key_days * 86400
        with self._lock:
            self.ks.set_secret(f"pgp:{email}", blob)
            self.db.run("INSERT OR REPLACE INTO pgp_keys(email, x25519_pub, ed25519_pub, mlkem_pub, mldsa_pub,"
                        " fingerprint, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
                        (email, xp, ep, kp, dp, fp, now, exp))
        return PublicKeys(email, xp, ep, kp, dp, fp, exp)

    def public(self, email: str) -> PublicKeys | None:
        with self._lock:
            r = self.db.one("SELECT * FROM pgp_keys WHERE email=?", (email,))
            if not r or r["expires_at"] < time.time() or not r["mlkem_pub"] or not r["mldsa_pub"]:
                return None  # includes keys made before post-quantum support
            if self.ks.get_secret(f"pgp:{email}") is None:
                return None
        return PublicKeys(email, r["x25519_pub"], r["ed25519_pub"], r["mlkem_pub"], r["mldsa_pub"],
                          r["fingerprint"], r["expires_at"])

    def ensure(self, email: str) -> PublicKeys:
        with self._lock:
            return self.public(email) or self.generate(email)

    def _private(self, email: str) -> _PrivateKeys:
        blob = self.ks.get_secret(f"pgp:{email}")
        if not blob:
            raise PgpError("private key unavailable")
        try:
            d = {k: base64.b64decode(v) for k, v in json.loads(blob).items() if k != "v"}
            return _PrivateKeys(X25519PrivateKey.from_private_bytes(d["x25519"]),
                                Ed25519PrivateKey.from_private_bytes(d["ed25519"]),
                                MLKEM768PrivateKey.from_seed_bytes(d["mlkem768"]),
                                MLDSA65PrivateKey.from_seed_bytes(d["mldsa65"]))
        except (KeyError, ValueError, TypeError) as exc:
            raise PgpError("private key unusable") from exc

    # ---- seal / open -----------------------------------------------------------------------
    @staticmethod
    def _kdf(ss_pq: bytes, ss_classical: bytes, transcript: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(transcript).digest(),
                    info=HKDF_INFO).derive(ss_pq + ss_classical)

    def seal(self, object_id: str, sender: str, recipient: str, plaintext: bytes, use: str = "secret") -> bytes:
        rk = self.public(recipient)
        if rk is None:
            raise PgpError("recipient has no valid key")
        me = self._private(sender)
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(_RAW, _PUB)
        ss_pq, kem_ct = MLKEM768PublicKey.from_public_bytes(rk.mlkem).encapsulate()
        key = self._kdf(ss_pq, eph.exchange(X25519PublicKey.from_public_bytes(rk.x25519)),
                        _frame(eph_pub, rk.x25519, kem_ct, rk.mlkem))
        meta = json.dumps({"v": VERSION, "suite": SUITE, "use": use, "sid": object_id, "to": recipient,
                           "from": sender, "fp": rk.fingerprint}, sort_keys=True).encode()
        ct = aes_gcm_encrypt(key, plaintext, meta)
        signed = _frame(SIG_CONTEXT, meta, eph_pub, kem_ct, ct)
        return json.dumps({"meta": _b64(meta), "eph": _b64(eph_pub), "kem": _b64(kem_ct), "ct": _b64(ct),
                           "sig": _b64(me.ed25519.sign(signed)),
                           "sig_pq": _b64(me.mldsa.sign(signed, SIG_CONTEXT))}).encode()

    def open(self, object_id: str, sender: str, recipient: str, package: bytes, use: str = "secret") -> bytes:
        try:
            d = json.loads(package)
            meta, eph_pub, kem_ct, ct, sig, sig_pq = (
                base64.b64decode(d[k]) for k in ("meta", "eph", "kem", "ct", "sig", "sig_pq"))
            m = json.loads(meta)
            header = (m["v"], m["suite"], m["use"], m["sid"], m["to"], m["from"])
        except (ValueError, KeyError, TypeError) as exc:
            raise CryptoError("malformed package") from exc
        # Exact match: no negotiation, so a package can't be downgraded to classical-only.
        if header != (VERSION, SUITE, use, object_id, recipient, sender):
            raise CryptoError("package metadata mismatch")
        sk = self.db.one("SELECT ed25519_pub, mldsa_pub FROM pgp_keys WHERE email=?", (sender,))
        if not sk or not sk["mldsa_pub"]:
            raise CryptoError("sender key unavailable")
        signed = _frame(SIG_CONTEXT, meta, eph_pub, kem_ct, ct)
        try:
            Ed25519PublicKey.from_public_bytes(sk["ed25519_pub"]).verify(sig, signed)
            MLDSA65PublicKey.from_public_bytes(sk["mldsa_pub"]).verify(sig_pq, signed, SIG_CONTEXT)
        except (InvalidSignature, ValueError) as exc:
            raise CryptoError("signature invalid") from exc
        me = self._private(recipient)
        x_pub = me.x25519.public_key().public_bytes(_RAW, _PUB)
        kem_pub = me.mlkem.public_key().public_bytes_raw()
        try:
            ss_x = me.x25519.exchange(X25519PublicKey.from_public_bytes(eph_pub))
            ss_pq = me.mlkem.decapsulate(kem_ct)
        except ValueError as exc:
            raise CryptoError("key agreement failed") from exc
        return aes_gcm_decrypt(self._kdf(ss_pq, ss_x, _frame(eph_pub, x_pub, kem_ct, kem_pub)), ct, meta)

    def seal_for(self, object_id: str, sender: str, recipients: list[str], plaintext: bytes, *,
                 mode: str, use: str) -> tuple[dict[str, bytes], list[str]]:
        """Seal to every recipient. Returns (packages, recipients that could not be sealed).

        prefer:   recipients without a key get one automatically.
        required: recipients must already have a key; the caller refuses the share otherwise.
        """
        if mode == "off":
            return {}, list(recipients)
        self.ensure(sender)
        packages: dict[str, bytes] = {}
        missing: list[str] = []
        for r in recipients:
            try:
                if mode == "prefer":
                    self.ensure(r)
                packages[r] = self.seal(object_id, sender, r, plaintext, use)
            except PgpError:
                missing.append(r)
        return packages, missing
