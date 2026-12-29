"""ID token validation (Part B rule 3)."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

import jwt
from jwt import PyJWK

from ..crypto import constant_time_equal
from .emails import canonical_email
from .rbac import Role

ALLOWED_ALGS = ("RS256",)
CLOCK_SKEW = 120
MFA_AMR = frozenset({"mfa", "otp", "hwk", "swk", "sms", "fpt", "face", "pop", "kba"})


class TokenError(Exception):
    """Validation failure. The message is for logs only and contains no token material."""


@dataclass(frozen=True)
class Identity:
    oid: str
    upn: str
    display_name: str
    roles: tuple[Role, ...] = field(default_factory=tuple)
    mfa: bool = False
    auth_time: int = 0
    tid: str | None = None


@dataclass(frozen=True)
class TokenRules:
    issuer: str
    audience: str
    allowed_domains: tuple[str, ...]
    mode: str  # entra_oidc | okta_oidc
    tenant_id: str | None = None
    role_map: dict[str, str] = field(default_factory=dict)
    require_role: bool = True
    require_mfa: bool = False


def _select_key(token: str, jwks: dict) -> PyJWK:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError("malformed token") from exc
    if header.get("alg") not in ALLOWED_ALGS:
        raise TokenError("algorithm not allowed")
    kid = header.get("kid")
    for jwk in jwks.get("keys", []):
        if jwk.get("kid") == kid and jwk.get("kty") == "RSA":
            if jwk.get("use", "sig") != "sig":
                continue
            return PyJWK(jwk, algorithm="RS256")
    raise TokenError("signing key not found")


GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")


def _email_of(claims: dict, mode: str) -> str:
    if mode == "google_oidc":
        if claims.get("email_verified") is not True:
            raise TokenError("email not verified")
        v = claims.get("email")
        if isinstance(v, str) and "@" in v:
            return canonical_email(v)
        raise TokenError("no email claim")
    for k in ("email", "preferred_username", "upn"):
        v = claims.get(k)
        if isinstance(v, str) and "@" in v:
            return canonical_email(v)
    raise TokenError("no email claim")


def map_roles(claims: dict, rules: TokenRules) -> tuple[Role, ...]:
    if "_claim_names" in claims or "_claim_sources" in claims or claims.get("hasgroups"):
        raise TokenError("group overage claim; refusing")
    source = claims.get("roles" if rules.mode == "entra_oidc" else "groups") or []
    if isinstance(source, str):
        source = [source]
    out: list[Role] = []
    for name in source:
        mapped = rules.role_map.get(str(name))
        if mapped is None:
            continue
        role = Role(mapped)  # config validation guarantees known roles
        if role not in out:
            out.append(role)
    return tuple(out)


def validate_id_token(token: str, jwks: dict, rules: TokenRules, nonce: str,
                      now: float | None = None) -> Identity:
    key = _select_key(token, jwks)
    now = time.time() if now is None else now
    try:
        claims = jwt.decode(
            token, key=key, algorithms=list(ALLOWED_ALGS), audience=rules.audience,
            issuer=list(GOOGLE_ISSUERS) if rules.mode == "google_oidc" else rules.issuer, leeway=CLOCK_SKEW,
            options={"require": ["exp", "iat", "iss", "aud", "sub"], "verify_signature": True,
                     "verify_exp": True, "verify_nbf": True, "verify_iat": True},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(f"token rejected: {type(exc).__name__}") from exc
    # Defence in depth on time claims (PyJWT honours leeway; re-check against our clock).
    if claims["exp"] + CLOCK_SKEW < now:
        raise TokenError("expired")
    if claims["iat"] - CLOCK_SKEW > now:
        raise TokenError("issued in the future")
    if "nbf" in claims and claims["nbf"] - CLOCK_SKEW > now:
        raise TokenError("not yet valid")
    if rules.mode == "entra_oidc" and "nbf" not in claims:
        raise TokenError("nbf required")
    tok_nonce = claims.get("nonce")
    if not isinstance(tok_nonce, str) or not constant_time_equal(tok_nonce, nonce):
        raise TokenError("nonce mismatch")
    aud = claims.get("aud")
    if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != rules.audience:
        raise TokenError("azp mismatch")
    tid = claims.get("tid")
    if rules.mode == "entra_oidc":
        if not rules.tenant_id or tid != rules.tenant_id:
            raise TokenError("tenant mismatch")
        oid = claims.get("oid")
        if not isinstance(oid, str) or not oid:
            raise TokenError("oid missing")
    else:
        oid = claims["sub"]
    email = _email_of(claims, rules.mode)
    domain = email.rsplit("@", 1)[1]
    if domain not in {d.lower() for d in rules.allowed_domains}:
        raise TokenError("domain not allowed")
    roles = map_roles(claims, rules)
    if rules.require_role and not roles:
        raise TokenError("no role assigned")
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    mfa = bool(set(map(str, amr)) & MFA_AMR)
    if rules.require_mfa and not mfa:
        raise TokenError("mfa required")
    auth_time = int(claims.get("auth_time") or claims["iat"])
    return Identity(oid=oid, upn=email, display_name=str(claims.get("name") or email),
                    roles=roles, mfa=mfa, auth_time=auth_time, tid=tid)


def jwks_fingerprint(jwks: dict) -> str:  # helpful for logs without leaking keys
    return str(len(json.dumps(jwks)))
