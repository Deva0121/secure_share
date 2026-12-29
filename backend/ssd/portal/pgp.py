"""Per-recipient sealing: X25519 ECDH + HKDF-SHA256 + AES-256-GCM, Ed25519 signatures."""
from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..crypto import CryptoError, aes_gcm_decrypt, aes_gcm_encrypt
from ..keystore import KeyStore
from .db import PortalDB

KEYRING_SERVICE = "AmbariCloudSecureShare.OpenPGP"
HKDF_INFO = b"AmbariCloud-openpgp-v2-seal"
_RAW = serialization.Encoding.Raw
_PUB = serialization.PublicFormat.Raw
_PRIV = serialization.PrivateFormat.Raw


class PgpError(Exception):
    pass


@dataclass(frozen=True)
class PublicKeys:
    email: str
    x25519: bytes
    ed25519: bytes
    fingerprint: str
    expires_at: float


def fingerprint(x_pub: bytes, ed_pub: bytes) -> str:
    return hashlib.sha256(x_pub + ed_pub).hexdigest()


class PgpService:
    def __init__(self, db: PortalDB, keystore: KeyStore, key_days: int) -> None:
        self.db, self.ks, self.key_days = db, keystore, key_days

    def generate(self, email: str) -> PublicKeys:
        x, ed = X25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        xp = x.public_key().public_bytes(_RAW, _PUB)
        ep = ed.public_key().public_bytes(_RAW, _PUB)
        blob = json.dumps({
            "x25519": base64.b64encode(x.private_bytes(_RAW, _PRIV, serialization.NoEncryption())).decode(),
            "ed25519": base64.b64encode(ed.private_bytes(_RAW, _PRIV, serialization.NoEncryption())).decode(),
        })
        self.ks.set_secret(f"pgp:{email}", blob)
        now = time.time()
        fp = fingerprint(xp, ep)
        exp = now + self.key_days * 86400
        self.db.run("INSERT OR REPLACE INTO pgp_keys(email, x25519_pub, ed25519_pub, fingerprint,"
                    " created_at, expires_at) VALUES (?,?,?,?,?,?)", (email, xp, ep, fp, now, exp))
        return PublicKeys(email, xp, ep, fp, exp)

    def public(self, email: str) -> PublicKeys | None:
        r = self.db.one("SELECT * FROM pgp_keys WHERE email=?", (email,))
        if not r or r["expires_at"] < time.time():
            return None
        if self.ks.get_secret(f"pgp:{email}") is None:
            return None
        return PublicKeys(email, r["x25519_pub"], r["ed25519_pub"], r["fingerprint"], r["expires_at"])

    def _private(self, email: str) -> tuple[X25519PrivateKey, Ed25519PrivateKey]:
        blob = self.ks.get_secret(f"pgp:{email}")
        if not blob:
            raise PgpError("private key unavailable")
        d = json.loads(blob)
        return (X25519PrivateKey.from_private_bytes(base64.b64decode(d["x25519"])),
                Ed25519PrivateKey.from_private_bytes(base64.b64decode(d["ed25519"])))

    @staticmethod
    def _kdf(shared: bytes, salt: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=HKDF_INFO).derive(shared)

    def seal(self, secret_id: str, sender: str, recipient: str, plaintext: bytes) -> bytes:
        rk = self.public(recipient)
        if rk is None:
            raise PgpError("recipient has no valid key")
        _, sender_ed = self._private(sender)
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(_RAW, _PUB)
        key = self._kdf(eph.exchange(X25519PublicKey.from_public_bytes(rk.x25519)), eph_pub + rk.x25519)
        aad = f"{secret_id}|{recipient}".encode()
        ct = aes_gcm_encrypt(key, plaintext, aad)
        meta = json.dumps({"v": 2, "sid": secret_id, "to": recipient, "from": sender,
                           "fp": rk.fingerprint}, sort_keys=True).encode()
        sig = sender_ed.sign(meta + b"||" + eph_pub + ct)
        return json.dumps({"meta": base64.b64encode(meta).decode(), "eph": base64.b64encode(eph_pub).decode(),
                           "ct": base64.b64encode(ct).decode(), "sig": base64.b64encode(sig).decode()}).encode()

    def open(self, secret_id: str, sender: str, recipient: str, package: bytes) -> bytes:
        try:
            d = json.loads(package)
            meta, eph_pub = base64.b64decode(d["meta"]), base64.b64decode(d["eph"])
            ct, sig = base64.b64decode(d["ct"]), base64.b64decode(d["sig"])
            m = json.loads(meta)
        except (ValueError, KeyError, TypeError) as exc:
            raise CryptoError("malformed package") from exc
        if m.get("sid") != secret_id or m.get("to") != recipient or m.get("from") != sender:
            raise CryptoError("package metadata mismatch")
        sk = self.db.one("SELECT ed25519_pub FROM pgp_keys WHERE email=?", (sender,))
        if not sk:
            raise CryptoError("sender key unavailable")
        try:
            Ed25519PublicKey.from_public_bytes(sk["ed25519_pub"]).verify(sig, meta + b"||" + eph_pub + ct)
        except InvalidSignature as exc:
            raise CryptoError("signature invalid") from exc
        x_priv, _ = self._private(recipient)
        my_pub = x_priv.public_key().public_bytes(_RAW, _PUB)
        key = self._kdf(x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub + my_pub)
        return aes_gcm_decrypt(key, ct, f"{secret_id}|{recipient}".encode())
