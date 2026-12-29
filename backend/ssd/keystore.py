"""OS keystore access (Windows Credential Manager / macOS Keychain / Secret Service)."""
from __future__ import annotations

import base64
import os
import secrets
import threading

import keyring
from keyring.backend import KeyringBackend
from keyring.errors import KeyringError, PasswordDeleteError

DEFAULT_SERVICE = "SecureShareDesktop"
_ENV_OVERRIDES = {"audit-hmac-key": "SSD_AUDIT_HMAC_KEY", "pin-pepper": "SSD_PIN_PEPPER"}


class KeyStoreError(Exception):
    pass


class MemoryKeyring(KeyringBackend):
    """Process-local keyring. Used by tests and by the portal only in development."""

    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        super().__init__()
        self._data: dict[tuple[str, str], str] = {}
        self._lock = threading.Lock()

    def get_password(self, service: str, username: str) -> str | None:
        with self._lock:
            return self._data.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        with self._lock:
            self._data[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        with self._lock:
            if (service, username) not in self._data:
                raise PasswordDeleteError("not found")
            del self._data[(service, username)]


class KeyStore:
    def __init__(self, service: str = DEFAULT_SERVICE, backend: KeyringBackend | None = None) -> None:
        self.service = service
        self._backend = backend
        self._lock = threading.Lock()

    def _kr(self):
        return self._backend if self._backend is not None else keyring.get_keyring()

    def get_or_create(self, name: str, nbytes: int = 32) -> bytes:
        env = _ENV_OVERRIDES.get(name)
        if env and os.environ.get(env):
            try:
                raw = base64.b64decode(os.environ[env], validate=True)
            except ValueError as exc:
                raise KeyStoreError(f"{env} is not valid base64") from exc
            if len(raw) != nbytes:
                raise KeyStoreError(f"{env} must decode to {nbytes} bytes")
            return raw
        with self._lock:
            try:
                existing = self._kr().get_password(self.service, name)
                if existing:
                    raw = base64.b64decode(existing)
                    if len(raw) != nbytes:
                        raise KeyStoreError(f"stored key '{name}' has wrong length")
                    return raw
                raw = secrets.token_bytes(nbytes)
                self._kr().set_password(self.service, name, base64.b64encode(raw).decode())
                if self._kr().get_password(self.service, name) is None:
                    raise KeyStoreError("keystore did not persist key")
                return raw
            except KeyringError as exc:
                raise KeyStoreError("OS keystore unavailable") from exc

    def get_secret(self, name: str) -> str | None:
        try:
            return self._kr().get_password(self.service, name)
        except KeyringError as exc:
            raise KeyStoreError("OS keystore unavailable") from exc

    def set_secret(self, name: str, value: str) -> None:
        try:
            self._kr().set_password(self.service, name, value)
        except KeyringError as exc:
            raise KeyStoreError("OS keystore unavailable") from exc

    def delete_secret(self, name: str) -> None:
        try:
            self._kr().delete_password(self.service, name)
        except PasswordDeleteError:
            pass
        except KeyringError as exc:
            raise KeyStoreError("OS keystore unavailable") from exc
