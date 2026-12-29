"""Cryptographic primitives. Everything security-relevant goes through here."""
from __future__ import annotations

import hmac
import secrets
import threading
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12
KEY_BYTES = 32

_PH = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16, type=Type.ID)


class CryptoError(Exception):
    """Raised on any decryption/authentication failure. Message never contains key material."""


def new_token(nbytes: int = 32) -> str:
    """256-bit (default) URL-safe capability token."""
    if nbytes < 32:
        raise ValueError("capability tokens must be at least 256 bits")
    return secrets.token_urlsafe(nbytes)


# Look-alikes (I l O o 0 1) are left out, and so are symbols that chat and mail apps rewrite (* _ ~ ` - . @ : quotes < >).
KEY_CLASSES = ("ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnpqrstuvwxyz", "23456789", "!#$%&+=?^")
ACCESS_KEY_LENGTH = 40
_KEY_CHARS = "".join(KEY_CLASSES)


def generate_access_key() -> str:
    """40 characters from the operating system's secure generator, about 240 bits. Drawn again until it has at least
    two of every class and starts and ends with a letter or digit, so nothing is lost when it is copied."""
    while True:
        key = "".join(secrets.choice(_KEY_CHARS) for _ in range(ACCESS_KEY_LENGTH))
        if key[0].isalnum() and key[-1].isalnum() and all(sum(c in cls for c in key) >= 2 for cls in KEY_CLASSES):
            return key


def access_key_fingerprint(key: str, pepper: bytes) -> str:
    """Recognises a key that was issued before without storing the key."""
    if not pepper or len(pepper) < 32:
        raise CryptoError("pin pepper unavailable")
    return hmac.new(pepper, b"access-key-fingerprint\0" + key.encode("utf-8"), "sha256").hexdigest()


def hash_pin(pin: str, pepper: bytes) -> str:
    if not pepper or len(pepper) < 32:
        raise CryptoError("pin pepper unavailable")
    return _PH.hash(pepper + pin.encode("utf-8"))


def verify_pin(pin_hash: str, pin: str, pepper: bytes) -> bool:
    if not pepper or len(pepper) < 32:
        return False
    try:
        return _PH.verify(pin_hash, pepper + pin.encode("utf-8"))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def constant_time_equal(a: str | bytes, b: str | bytes) -> bool:
    if isinstance(a, str):
        a = a.encode("utf-8")
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hmac.compare_digest(a, b)


def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_gcm_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return nonce || ciphertext||tag with a random 96-bit nonce."""
    if len(key) != KEY_BYTES:
        raise CryptoError("invalid key length")
    nonce = secrets.token_bytes(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aes_gcm_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if len(key) != KEY_BYTES or len(blob) < NONCE_BYTES + 16:
        raise CryptoError("decryption failed")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_BYTES], blob[NONCE_BYTES:], aad)
    except InvalidTag as exc:
        raise CryptoError("decryption failed") from exc


class SealedValue:
    """Holds a value encrypted under a random in-process key; wipe() destroys the key."""

    def __init__(self, value: bytes, ttl_seconds: float | None = None) -> None:
        self._lock = threading.Lock()
        self._key: bytearray | None = bytearray(new_key())
        self._blob = aes_gcm_encrypt(bytes(self._key), value, b"sealed-value")
        self._expires = time.monotonic() + ttl_seconds if ttl_seconds else None

    @property
    def wiped(self) -> bool:
        return self._key is None

    def reveal(self, consume: bool = False) -> bytes:
        with self._lock:
            if self._expires is not None and time.monotonic() >= self._expires:
                self._wipe_locked()
            if self._key is None:
                raise CryptoError("value no longer available")
            value = aes_gcm_decrypt(bytes(self._key), self._blob, b"sealed-value")
            if consume:
                self._wipe_locked()
            return value

    def wipe(self) -> None:
        with self._lock:
            self._wipe_locked()

    def _wipe_locked(self) -> None:
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0
        self._key = None
        self._blob = b""

    def __repr__(self) -> str:  # never show contents
        return "<SealedValue wiped>" if self._key is None else "<SealedValue>"
