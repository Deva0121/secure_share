from __future__ import annotations

import time

import pytest

from conftest import FakeProvider, raw_config, stepup
from ssd.auth.emails import canonical_email
from ssd.auth.tokens import TokenError, TokenRules, validate_id_token
from ssd.portal.config import ConfigError, parse_config

CID = "123456789012-abcdefghijklmnop.apps.googleusercontent.com"
NONCE = "n-1"
RULES = TokenRules(issuer="https://accounts.google.com", audience=CID, allowed_domains=("gmail.com",),
                   mode="google_oidc", require_role=False, require_mfa=False)


def claims(**kw):
    now = int(time.time())
    c = {"iss": "https://accounts.google.com", "aud": CID, "azp": CID, "sub": "1098765", "iat": now,
         "exp": now + 300, "nonce": NONCE, "email": "Jane.Doe@gmail.com", "email_verified": True, "name": "Jane"}
    c.update(kw)
    return c


@pytest.fixture(scope="module")
def p():
    return FakeProvider()


@pytest.mark.parametrize("iss", ["https://accounts.google.com", "accounts.google.com"])
def test_google_token_accepted_with_both_issuer_forms(p, iss):
    ident = validate_id_token(p.sign(claims(iss=iss)), p.jwks(), RULES, NONCE)
    assert ident.upn == "janedoe@gmail.com" and ident.oid == "1098765"


@pytest.mark.parametrize("bad", [
    {"email_verified": False}, {"email_verified": "true"}, {"email": "x@yahoo.com"},
    {"iss": "https://evil.example"}, {"aud": "other.apps.googleusercontent.com"}, {"nonce": "zzz"},
])
def test_google_token_rejections(p, bad):
    c = claims(**bad)
    if "email_verified" in bad and bad["email_verified"] is None:
        c.pop("email_verified")
    with pytest.raises(TokenError):
        validate_id_token(p.sign(c), p.jwks(), RULES, NONCE)


def test_google_token_without_email_verified_rejected(p):
    c = claims()
    c.pop("email_verified")
    with pytest.raises(TokenError):
        validate_id_token(p.sign(c), p.jwks(), RULES, NONCE)


@pytest.mark.parametrize("raw,canon", [
    ("Jane.Doe@gmail.com", "janedoe@gmail.com"), ("jane.doe+work@GMAIL.com", "janedoe@gmail.com"),
    ("janedoe@googlemail.com", "janedoe@gmail.com"), ("first.last+x@example.org", "first.last+x@example.org"),
])
def test_canonical_email(raw, canon):
    assert canonical_email(raw) == canon


def _google(tmp_path, **auth):
    raw = raw_config(tmp_path)
    raw["auth"] = {"mode": "google_oidc", "client_id": CID, "allowed_domains": ["gmail.com"], "require_mfa": False}
    raw["auth"].update(auth)
    return raw


def test_google_config_valid(tmp_path):
    cfg = parse_config(_google(tmp_path))
    assert cfg.auth.effective_issuer == "https://accounts.google.com" and cfg.auth.provider_name == "Google"


@pytest.mark.parametrize("auth,portal", [
    ({"require_mfa": True}, {}), ({"require_mfa": None}, {}), ({"client_id": "not-a-google-client"}, {}),
    ({}, {"access_source": "idp"}),
])
def test_google_config_rejections(tmp_path, auth, portal):
    raw = _google(tmp_path, **auth)
    if auth.get("require_mfa", False) is None:
        raw["auth"].pop("require_mfa")
    raw["portal"].update(portal)
    with pytest.raises(ConfigError):
        parse_config(raw)


def test_bootstrap_admin_is_canonicalised(tmp_path):
    raw = _google(tmp_path)
    raw["portal"]["bootstrap_admins"] = ["Ad.Min+ops@gmail.com"]
    assert parse_config(raw).bootstrap_admins == ("admin@gmail.com",)


def test_gmail_aliases_resolve_to_one_recipient_and_grant(login, portal):
    alice, admin = login("alice"), login("admin")
    stepup(admin)
    admin.post("/admin/access/grant", {"email": "Bob.Smith+test@googlemail.com", "role": "user",
                                       "justification": "testing aliases"})
    assert portal.db.one("SELECT email FROM app_access WHERE email=?", ("bobsmith@gmail.com",))
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": "v4lue!", "expires_minutes": "60",
                                    "view_seconds": "30", "recipients": "bob.smith@gmail.com, BobSmith+x@gmail.com"})
    assert r.status_code == 200
    rows = portal.db.all("SELECT email FROM secret_recipients")
    assert [x["email"] for x in rows] == ["bobsmith@gmail.com"]


def test_self_alias_is_still_self(login):
    alice = login("alice")
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": "v", "expires_minutes": "60",
                                    "view_seconds": "30", "recipients": "a.lice+me@gmail.com"})
    assert r.status_code == 400


def test_other_domains_rejected(login, portal):
    alice = login("alice")
    r = alice.post("/secrets/new", {"name": "n", "type": "password", "value": "v", "expires_minutes": "60",
                                    "view_seconds": "30", "recipients": "bob@ambaricloud.example"})
    assert r.status_code == 400 and "gmail.com" in r.get_data(as_text=True)


def test_dev_config_uses_okta_and_example():
    from ssd.paths import CONFIG_ROOT
    from ssd.portal.config import load_config
    cfg = load_config(CONFIG_ROOT / "portal-dev.toml")
    assert cfg.auth.mode == "okta_oidc" and cfg.auth.effective_issuer == "https://your-org.okta.com"
    assert cfg.auth.allowed_domains == ("example.com",) and cfg.auth.require_mfa
    assert all(e.endswith("@example.com") for e in cfg.bootstrap_admins)


def test_okta_example_token_rules(p):
    """Only verified @example.com users from the configured Okta org get through."""
    iss = "https://your-org.okta.com"
    rules = TokenRules(issuer=iss, audience="0oaX", allowed_domains=("example.com",), mode="okta_oidc",
                       require_role=False, require_mfa=True)
    now = int(time.time())
    base = {"iss": iss, "aud": "0oaX", "sub": "00u1", "iat": now, "exp": now + 300, "nonce": NONCE,
            "email": "Person@Example.com", "amr": ["pwd", "mfa"]}
    assert validate_id_token(p.sign(base), p.jwks(), rules, NONCE).upn == "person@example.com"
    for bad in ({"email": "x@gmail.com"}, {"amr": ["pwd"]}, {"iss": "https://your-org-admin.okta.com"},
                {"email": "x@example.com.evil.io"}):
        with pytest.raises(TokenError):
            validate_id_token(p.sign({**base, **bad}), p.jwks(), rules, NONCE)
