"""OIDC Authorization Code + PKCE (S256) client for Okta and Entra ID."""
from __future__ import annotations

import base64
import hashlib
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlencode

import requests

from ..crypto import new_token


class OidcError(Exception):
    pass


def pkce_pair() -> tuple[str, str]:
    verifier = new_token(48)  # 64 chars, within RFC 7636 43..128
    return verifier, s256(verifier)


def s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()


@dataclass
class AuthRequest:
    url: str
    state: str
    nonce: str
    verifier: str


class OidcProvider:
    """Discovery + JWKS cache + code exchange. Network failures fail closed (raise)."""

    def __init__(self, issuer: str, client_id: str, scopes: list[str], *, timeout: float = 10.0,
                 session: requests.Session | None = None) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self.scopes = scopes
        self.timeout = timeout
        self._http = session or requests.Session()
        self._meta: dict | None = None
        self._jwks: dict | None = None
        self._jwks_at = 0.0
        self._lock = threading.Lock()

    def _get_json(self, url: str) -> dict:
        if not url.startswith("https://"):
            raise OidcError("IdP endpoints must use https")
        try:
            r = self._http.get(url, timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError) as exc:
            raise OidcError("identity provider unreachable") from exc

    def metadata(self) -> dict:
        with self._lock:
            if self._meta is None:
                meta = self._get_json(self.issuer + "/.well-known/openid-configuration")
                if meta.get("issuer", "").rstrip("/") != self.issuer:
                    raise OidcError("discovery issuer mismatch")
                self._meta = meta
            return self._meta

    def jwks(self, force: bool = False) -> dict:
        meta = self.metadata()
        with self._lock:
            if force or self._jwks is None or time.time() - self._jwks_at > 3600:
                self._jwks = self._get_json(meta["jwks_uri"])
                self._jwks_at = time.time()
            return self._jwks

    def begin(self, redirect_uri: str, *, prompt: str | None = None, max_age: int | None = None,
              acr_values: str | None = None, login_hint: str | None = None) -> AuthRequest:
        meta = self.metadata()
        state, nonce = new_token(), new_token()
        verifier, challenge = pkce_pair()
        params = {
            "response_type": "code", "client_id": self.client_id, "redirect_uri": redirect_uri,
            "scope": " ".join(self.scopes), "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }
        if prompt:
            params["prompt"] = prompt
        if max_age is not None:
            params["max_age"] = str(max_age)
        if acr_values:
            params["acr_values"] = acr_values
        if login_hint:
            params["login_hint"] = login_hint
        return AuthRequest(meta["authorization_endpoint"] + "?" + urlencode(params), state, nonce, verifier)

    def exchange(self, code: str, verifier: str, redirect_uri: str, client_secret: str | None) -> dict:
        meta = self.metadata()
        data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
                "code_verifier": verifier, "client_id": self.client_id}
        auth = (self.client_id, client_secret) if client_secret else None
        try:
            r = self._http.post(meta["token_endpoint"], data=data, auth=auth, timeout=self.timeout)
        except requests.RequestException as exc:
            raise OidcError("token endpoint unreachable") from exc
        if r.status_code != 200:
            raise OidcError(f"token endpoint returned {r.status_code}")
        try:
            body = r.json()
        except ValueError as exc:
            raise OidcError("token response not json") from exc
        if not isinstance(body.get("id_token"), str):
            raise OidcError("no id_token in response")
        return body
