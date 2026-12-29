from __future__ import annotations

import pytest

from conftest import raw_config
from ssd.keystore import MemoryKeyring
from ssd.portal.app import create_app
from ssd.portal.config import ConfigError, load_config, parse_config


def test_missing_config_fails_closed(monkeypatch, tmp_path):
    monkeypatch.delenv("SSD_PORTAL_CONFIG", raising=False)
    with pytest.raises(ConfigError):
        load_config()
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.toml")


def test_invalid_toml_fails(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text("this is = = not toml", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(p)


def test_dev_config_file_loads():
    from ssd.paths import CONFIG_ROOT
    cfg = load_config(CONFIG_ROOT / "portal-dev.toml")
    assert cfg.is_dev and cfg.kek_provider == "local-dev"


@pytest.mark.parametrize("override", [
    {"environment": "production", "public_origin": "https://ss.example", "kek_provider": "local-dev",
     "scanner": "defender", "keystore": "os", "dev_login": False},
    {"environment": "production", "public_origin": "https://ss.example", "kek_provider": "azure-keyvault",
     "scanner": "defender", "keystore": "os", "dev_login": True},
    {"environment": "production", "public_origin": "https://ss.example", "kek_provider": "azure-keyvault",
     "scanner": "dev-eicar", "keystore": "os", "dev_login": False},
    {"environment": "production", "public_origin": "http://ss.example", "kek_provider": "azure-keyvault",
     "scanner": "defender", "keystore": "os", "dev_login": False},
    {"environment": "staging", "public_origin": "https://ss.example", "kek_provider": "azure-keyvault",
     "scanner": "defender", "keystore": "memory", "dev_login": False},
    {"environment": "qa"},
    {"view_durations": [2, 30]},
    {"view_durations": [15, 30], "default_view_seconds": 45},
    {"kek_provider": "hsm-magic"},
    {"pgp_mode": "sometimes"},
    {"access_source": "ldap"},
    {"port": 0},
    {"grant_minutes": -5},
    {"bootstrap_admins": ["boss@evil.example"]},
    {"bootstrap_admins": ["not-an-email"]},
    {"trusted_proxy_count": 9},
])
def test_invalid_portal_fields_rejected(tmp_path, override):
    with pytest.raises(ConfigError):
        parse_config(raw_config(tmp_path, **override))


@pytest.mark.parametrize("mutate", [
    lambda a: a.update(mode="saml"),
    lambda a: a.update(allowed_domains=[]),
    lambda a: a.update(issuer="http://insecure.example"),
    lambda a: a.update(group_role_map={"G": "superuser"}),
    lambda a: a.update(mode="entra_oidc", tenant_id="not-a-guid", client_id="also-not"),
    lambda a: a.update(client_secret="hunter2"),
    lambda a: a.update(scopes=["profile"]),
])
def test_invalid_auth_fields_rejected(tmp_path, mutate):
    raw = raw_config(tmp_path)
    mutate(raw["auth"])
    with pytest.raises(ConfigError):
        parse_config(raw)


def test_unimplemented_kek_provider_refuses_to_start(tmp_path, monkeypatch, provider):
    monkeypatch.setenv("SSD_OIDC_CLIENT_SECRET", "fake-secret-for-test")
    cfg = parse_config(raw_config(tmp_path, environment="production", public_origin="https://ss.example",
                                  kek_provider="azure-keyvault", scanner="defender", keystore="os",
                                  dev_login=False))
    with pytest.raises(ConfigError, match="not implemented"):
        create_app(cfg, provider=provider, keyring_backend=MemoryKeyring())


def test_production_requires_client_secret_env(tmp_path, provider):
    cfg = parse_config(raw_config(tmp_path, environment="production", public_origin="https://ss.example",
                                  kek_provider="azure-keyvault", scanner="defender", keystore="os",
                                  dev_login=False))
    with pytest.raises(ConfigError, match="SSD_OIDC_CLIENT_SECRET"):
        create_app(cfg, provider=provider, keyring_backend=MemoryKeyring())


def test_dev_login_needs_all_three_switches(tmp_path, monkeypatch):
    cfg = parse_config(raw_config(tmp_path))
    assert cfg.dev_login_enabled()
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "0")
    assert not cfg.dev_login_enabled()
    monkeypatch.setenv("SSD_ALLOW_DEV_LOGIN", "1")
    assert not parse_config(raw_config(tmp_path, dev_login=False)).dev_login_enabled()
