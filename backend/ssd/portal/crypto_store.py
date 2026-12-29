"""Envelope encryption: per-object DEK wrapped by a KEK provider (Part B rule 5)."""
from __future__ import annotations

import hashlib
import os
import secrets
import struct
from abc import ABC, abstractmethod
from pathlib import Path
from typing import BinaryIO, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..crypto import CryptoError, aes_gcm_decrypt, aes_gcm_encrypt, new_key
from .config import ConfigError, PortalConfig

CHUNK = 1024 * 1024
FILE_MAGIC = b"SSPF1"


class KekProvider(ABC):
    kek_id: str

    @abstractmethod
    def wrap(self, dek: bytes, object_id: str) -> bytes: ...

    @abstractmethod
    def unwrap(self, wrapped: bytes, object_id: str) -> bytes: ...


class LocalDevKek(KekProvider):
    """Key file in data_dir. Development only (config validation enforces this)."""

    kek_id = "local-dev-1"

    def __init__(self, data_dir: Path) -> None:
        path = Path(data_dir) / "kek-dev.key"
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(new_key())
        key = path.read_bytes()
        if len(key) != 32:
            raise ConfigError("dev KEK file is corrupt")
        self._kek = key

    def wrap(self, dek: bytes, object_id: str) -> bytes:
        return aes_gcm_encrypt(self._kek, dek, b"dek|" + object_id.encode())

    def unwrap(self, wrapped: bytes, object_id: str) -> bytes:
        return aes_gcm_decrypt(self._kek, wrapped, b"dek|" + object_id.encode())


def get_kek_provider(cfg: PortalConfig) -> KekProvider:
    if cfg.kek_provider == "local-dev":
        if not cfg.is_dev:
            raise ConfigError("local-dev KEK refused outside development")
        return LocalDevKek(cfg.data_dir)
    # Fail closed: a production KEK provider must exist before the portal may start.
    raise ConfigError(f"KEK provider '{cfg.kek_provider}' is not implemented; refusing to start")


class Vault:
    def __init__(self, kek: KekProvider) -> None:
        self.kek = kek

    def encrypt_value(self, object_id: str, plaintext: bytes) -> tuple[bytes, bytes]:
        dek = new_key()
        ct = aes_gcm_encrypt(dek, plaintext, b"secret|" + object_id.encode())
        return self.kek.wrap(dek, object_id), ct

    def decrypt_value(self, object_id: str, wrapped_dek: bytes, ciphertext: bytes) -> bytes:
        dek = self.kek.unwrap(wrapped_dek, object_id)
        return aes_gcm_decrypt(dek, ciphertext, b"secret|" + object_id.encode())

    # ---- streamed files: chunked AES-256-GCM, nonce = prefix(4) || counter(8) -------------
    def encrypt_file(self, object_id: str, src: BinaryIO, dst: BinaryIO) -> tuple[bytes, int, str]:
        dek = new_key()
        aes = AESGCM(dek)
        prefix = secrets.token_bytes(4)
        dst.write(FILE_MAGIC + prefix)
        digest = hashlib.sha256()
        total = 0
        idx = 0
        buf = src.read(CHUNK)
        while True:
            nxt = src.read(CHUNK) if buf else b""
            final = not nxt
            digest.update(buf)
            total += len(buf)
            aad = f"file|{object_id}|{idx}|{int(final)}".encode()
            ct = aes.encrypt(prefix + struct.pack(">Q", idx), buf, aad)
            dst.write(struct.pack(">I", len(ct)) + ct)
            if final:
                break
            buf = nxt
            idx += 1
        return self.kek.wrap(dek, object_id), total, digest.hexdigest()

    def decrypting_reader(self, object_id: str, wrapped_dek: bytes | None, path: Path, *,
                          dek: bytes | None = None) -> Iterator[bytes]:
        """Pass dek for a sealed file (no vault copy of its key exists); otherwise wrapped_dek is used."""
        if dek is None:
            if wrapped_dek is None:
                raise CryptoError("no key for this file")
            dek = self.kek.unwrap(wrapped_dek, object_id)
        return _DecryptingReader(AESGCM(dek), object_id, Path(path))

    def verify_file(self, object_id: str, wrapped_dek: bytes | None, path: Path, *, dek: bytes | None = None) -> None:
        for _ in self.decrypting_reader(object_id, wrapped_dek, path, dek=dek):
            pass


class _DecryptingReader:
    def __init__(self, aes: AESGCM, object_id: str, path: Path) -> None:
        self._aes, self._oid, self._path = aes, object_id, path

    def __iter__(self) -> Iterator[bytes]:
        with open(self._path, "rb") as f:
            head = f.read(len(FILE_MAGIC) + 4)
            if not head.startswith(FILE_MAGIC):
                raise CryptoError("bad file header")
            prefix = head[len(FILE_MAGIC):]
            idx = 0
            while True:
                ln = f.read(4)
                if len(ln) != 4:
                    raise CryptoError("truncated ciphertext")
                ct = f.read(struct.unpack(">I", ln)[0])
                final = f.peek(1) == b"" if hasattr(f, "peek") else False
                aad = f"file|{self._oid}|{idx}|{int(final)}".encode()
                try:
                    pt = self._aes.decrypt(prefix + struct.pack(">Q", idx), ct, aad)
                except InvalidTag as exc:
                    raise CryptoError("file integrity check failed") from exc
                yield pt
                if final:
                    return
                idx += 1
