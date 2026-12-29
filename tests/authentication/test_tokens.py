from __future__ import annotations

import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import CLIENT_ID, DOMAIN, ISSUER, FakeProvider
from ssd.auth.oidc import s256
from ssd.auth.rbac import Role
from ssd.auth.tokens import TokenError, TokenRules, validate_id_token

TENANT = "00000000-0000-0000-0000-00000000000a"
NONCE = "n-123"


def okta_rules(**kw) -> TokenRules:
    base = dict(issuer=ISSUER, audience=CLIENT_ID, allowed_domains=(DOMAIN,), mode="okta_oidc",
                role_map={"SS-Users": "user"}, require_role=True, require_mfa=True)
    base.update(kw)
    return TokenRules(**base)


def entra_rules(**kw) -> TokenRules:
    base = dict(issuer=f"https://login.microsoftonline.com/{TENANT}/v2.0", audience=CLIENT_ID,
                allowed_domains=(DOMAIN,), mode="entra_oidc", tenant_id=TENANT,
                role_map={"SecureShare.User": "user"}, require_role=True)
    base.update(kw)
    return TokenRules(**base)


def okta_claims(**kw) -> dict:
    now = int(time.time())
    c = {"iss": ISSUER, "aud": CLIENT_ID, "sub": "00u1", "iat": now, "exp": now + 300, "nonce": NONCE,
         "email": f"alice@{DOMAIN}", "name": "Alice", "amr": ["pwd", "mfa"], "groups": ["SS-Users"]}
    c.update(kw)
    return c


@pytest.fixture(scope="module")
def p():
    return FakeProvider()


def test_valid_okta_token(p):
    ident = validate_id_token(p.sign(okta_claims()), p.jwks(), okta_rules(), NONCE)
    assert ident.upn == f"alice@{DOMAIN}" and ident.roles == (Role.USER,) and ident.mfa


def test_valid_entra_token(p):
    now = int(time.time())
    c = okta_claims(iss=entra_rules().issuer, tid=TENANT, oid="oid-1", nbf=now, roles=["SecureShare.User"])
    c.pop("groups")
    ident = validate_id_token(p.sign(c), p.jwks(), entra_rules(), NONCE)
    assert ident.oid == "oid-1"


def _bad(p, rules=None, **claims):
    return p.sign(okta_claims(**claims)), rules or okta_rules()


@pytest.mark.parametrize("case", [
    "alg_none", "hs256", "wrong_iss", "wrong_aud", "expired", "nbf_future", "iat_future", "nonce_mismatch",
    "foreign_domain", "no_role", "overage_names", "overage_hasgroups", "no_mfa", "unknown_kid", "other_key",
    "missing_exp", "garbage",
])
def test_rejections(p, case):
    now = int(time.time())
    rules = okta_rules()
    nonce = NONCE
    if case == "alg_none":
        tok = jwt.encode(okta_claims(), None, algorithm="none", headers={"kid": "k1"})
    elif case == "hs256":
        tok = jwt.encode(okta_claims(), "s" * 32, algorithm="HS256", headers={"kid": "k1"})
    elif case == "wrong_iss":
        tok = p.sign(okta_claims(iss="https://evil.example"))
    elif case == "wrong_aud":
        tok = p.sign(okta_claims(aud="someone-else"))
    elif case == "expired":
        tok = p.sign(okta_claims(exp=now - 1000, iat=now - 2000))
    elif case == "nbf_future":
        tok = p.sign(okta_claims(nbf=now + 1000))
    elif case == "iat_future":
        tok = p.sign(okta_claims(iat=now + 1000, exp=now + 2000))
    elif case == "nonce_mismatch":
        tok, nonce = p.sign(okta_claims()), "other"
    elif case == "foreign_domain":
        tok = p.sign(okta_claims(email="mallory@evil.example"))
    elif case == "no_role":
        tok = p.sign(okta_claims(groups=["Unmapped"]))
    elif case == "overage_names":
        tok = p.sign(okta_claims(_claim_names={"groups": "src1"}))
    elif case == "overage_hasgroups":
        tok = p.sign(okta_claims(hasgroups=True))
    elif case == "no_mfa":
        tok = p.sign(okta_claims(amr=["pwd"]))
    elif case == "unknown_kid":
        tok = p.sign(okta_claims(), kid="nope")
    elif case == "other_key":
        tok = p.sign(okta_claims(), key=rsa.generate_private_key(public_exponent=65537, key_size=2048))
    elif case == "missing_exp":
        c = okta_claims()
        c.pop("exp")
        tok = p.sign(c)
    else:
        tok = "not.a.jwt"
    with pytest.raises(TokenError):
        validate_id_token(tok, p.jwks(), rules, nonce)


def test_entra_wrong_tenant_and_missing_oid(p):
    now = int(time.time())
    base = okta_claims(iss=entra_rules().issuer, nbf=now, roles=["SecureShare.User"], oid="o")
    with pytest.raises(TokenError):
        validate_id_token(p.sign({**base, "tid": "ffffffff-0000-0000-0000-000000000000"}), p.jwks(), entra_rules(), NONCE)
    no_oid = {**base, "tid": TENANT}
    no_oid.pop("oid")
    with pytest.raises(TokenError):
        validate_id_token(p.sign(no_oid), p.jwks(), entra_rules(), NONCE)
    no_nbf = {**base, "tid": TENANT}
    no_nbf.pop("nbf")
    with pytest.raises(TokenError):
        validate_id_token(p.sign(no_nbf), p.jwks(), entra_rules(), NONCE)


def test_managed_access_does_not_require_idp_role(p):
    ident = validate_id_token(p.sign(okta_claims(groups=[])), p.jwks(), okta_rules(require_role=False), NONCE)
    assert ident.roles == ()


def test_pkce_s256_rfc7636_vector():
    assert s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
