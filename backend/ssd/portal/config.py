"""Portal configuration. Missing or invalid config -> ConfigError (fail closed)."""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

from ..auth.emails import canonical_email
from ..auth.rbac import PORTAL_ROLES, Role


class ConfigError(Exception):
    pass


GOOGLE_ISSUER = "https://accounts.google.com"
GOOGLE_CLIENT_ID = re.compile(r"^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$")
GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
EMAIL = re.compile(r"^[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
ENVIRONMENTS = {"development", "staging", "production"}
KEK_PROVIDERS = {"local-dev", "azure-keyvault"}
SCANNERS = {"defender", "dev-eicar"}
PGP_MODES = {"off", "prefer", "required"}
_PORTAL_ROLE_NAMES = {r.value for r in PORTAL_ROLES}


@dataclass(frozen=True)
class PortalAuthConfig:
    mode: str
    client_id: str
    allowed_domains: tuple[str, ...]
    issuer: str = ""
    tenant_id: str = ""
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    group_role_map: dict[str, str] = field(default_factory=dict)
    app_role_map: dict[str, str] = field(default_factory=dict)
    require_mfa: bool = True
    acr_values: str = ""

    @property
    def effective_issuer(self) -> str:
        if self.mode == "entra_oidc":
            return f"https://login.microsoftonline.com/{self.tenant_id}/v2.0"
        if self.mode == "google_oidc":
            return GOOGLE_ISSUER
        return self.issuer.rstrip("/")

    @property
    def role_map(self) -> dict[str, str]:
        if self.mode == "google_oidc":
            return {}  # Google tokens carry no roles or groups; access is always managed
        return self.app_role_map if self.mode == "entra_oidc" else self.group_role_map

    @property
    def provider_name(self) -> str:
        return {"entra_oidc": "Microsoft", "okta_oidc": "Okta", "google_oidc": "Google"}[self.mode]


@dataclass(frozen=True)
class PortalConfig:
    auth: PortalAuthConfig
    environment: str
    public_origin: str
    bind_host: str
    port: int
    data_dir: Path
    trusted_proxy_count: int = 0
    kek_provider: str = "local-dev"
    scanner: str = "defender"
    defender_path: str = r"%ProgramFiles%\Windows Defender\MpCmdRun.exe"
    dev_login: bool = False
    keystore: str = "os"
    expiry_options: tuple[int, ...] = (5, 15, 30, 60, 120, 240, 360)
    view_durations: tuple[int, ...] = (15, 30, 60)
    default_view_seconds: int = 30
    grant_minutes: int = 15
    stepup_seconds: int = 300
    pgp_mode: str = "off"
    pgp_key_days: int = 365
    access_source: str = "managed"
    bootstrap_admins: tuple[str, ...] = ()
    directory: str = "local"
    session_idle_minutes: int = 15
    session_absolute_hours: int = 8
    max_file_bytes: int = 1024**3
    max_files_per_share: int = 10
    max_secret_bytes: int = 64 * 1024
    max_recipients: int = 20
    requests_per_minute: int = 120
    auth_requests_per_minute: int = 20
    pin_max_attempts: int = 5
    file_expiry_hours: tuple[int, ...] = (1, 24, 72, 168)
    connection_limit: int = 100
    channel_timeout: int = 120

    @property
    def is_dev(self) -> bool:
        return self.environment == "development"

    @property
    def https(self) -> bool:
        return self.public_origin.startswith("https://")

    def dev_login_enabled(self) -> bool:
        """Three independent switches must all be on."""
        return (self.environment == "development" and self.dev_login is True
                and os.environ.get("SSD_ALLOW_DEV_LOGIN") == "1")

    def allowed_hosts(self) -> frozenset[str]:
        hosts = {urlparse(self.public_origin).netloc.lower()}
        if self.is_dev:
            hosts |= {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}
        return frozenset(hosts)


def _req(d: dict, key: str, typ: type, section: str) -> Any:
    if key not in d:
        raise ConfigError(f"[{section}] {key} is required")
    v = d[key]
    if typ is int and isinstance(v, bool):
        raise ConfigError(f"[{section}] {key} must be an integer")
    if not isinstance(v, typ):
        raise ConfigError(f"[{section}] {key} must be {typ.__name__}")
    return v


def _ints(v: Any, name: str, lo: int, hi: int) -> tuple[int, ...]:
    if not isinstance(v, list) or not v or not all(isinstance(x, int) and not isinstance(x, bool) for x in v):
        raise ConfigError(f"{name} must be a non-empty list of integers")
    if any(x < lo or x > hi for x in v):
        raise ConfigError(f"{name} values must be in {lo}..{hi}")
    return tuple(v)


def _role_map(v: Any, name: str) -> dict[str, str]:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise ConfigError(f"{name} must be a table")
    for k, role in v.items():
        if role not in _PORTAL_ROLE_NAMES:
            raise ConfigError(f"{name} maps '{k}' to unknown role")
    return {str(k): str(r) for k, r in v.items()}


def parse_config(raw: dict, base_dir: Path | None = None) -> PortalConfig:
    if "client_secret" in str(raw.get("auth", {})).lower():
        raise ConfigError("client secrets must not be stored in config; use SSD_OIDC_CLIENT_SECRET")
    a = raw.get("auth")
    p = raw.get("portal")
    if not isinstance(a, dict) or not isinstance(p, dict):
        raise ConfigError("[auth] and [portal] sections are required")

    mode = _req(a, "mode", str, "auth")
    if mode not in {"okta_oidc", "entra_oidc", "google_oidc"}:
        raise ConfigError("[auth] mode must be google_oidc, okta_oidc or entra_oidc")
    client_id = _req(a, "client_id", str, "auth")
    domains = a.get("allowed_domains")
    if not isinstance(domains, list) or not domains or not all(isinstance(d, str) and d for d in domains):
        raise ConfigError("[auth] allowed_domains must be a non-empty list")
    issuer, tenant = str(a.get("issuer", "")), str(a.get("tenant_id", ""))
    if mode == "entra_oidc":
        if not GUID.match(tenant) or not GUID.match(client_id):
            raise ConfigError("[auth] tenant_id and client_id must be GUIDs for entra_oidc")
    elif mode == "google_oidc":
        if not GOOGLE_CLIENT_ID.match(client_id):
            raise ConfigError("[auth] google_oidc client_id must look like <number>-<id>.apps.googleusercontent.com")
        if a.get("require_mfa", True) is not False:
            # Google ID tokens don't say whether 2-Step Verification was used, so we can't enforce it.
            raise ConfigError("[auth] google_oidc cannot verify MFA; set require_mfa = false explicitly "
                              "and require 2-Step Verification on the Google accounts instead")
    else:
        if not issuer.startswith("https://") or not client_id:
            raise ConfigError("[auth] okta_oidc requires an https issuer and client_id")
    scopes = a.get("scopes", ["openid", "profile", "email"])
    if "openid" not in scopes:
        raise ConfigError("[auth] scopes must include openid")
    auth = PortalAuthConfig(
        mode=mode, client_id=client_id, allowed_domains=tuple(d.lower() for d in domains),
        issuer=issuer, tenant_id=tenant, scopes=tuple(scopes),
        group_role_map=_role_map(a.get("group_role_map"), "group_role_map"),
        app_role_map=_role_map(a.get("app_role_map"), "app_role_map"),
        require_mfa=bool(a.get("require_mfa", True)), acr_values=str(a.get("acr_values", "")))

    env = _req(p, "environment", str, "portal")
    if env not in ENVIRONMENTS:
        raise ConfigError("[portal] environment must be development, staging or production")
    origin = _req(p, "public_origin", str, "portal").rstrip("/")
    u = urlparse(origin)
    if u.scheme not in {"http", "https"} or not u.netloc or u.path:
        raise ConfigError("[portal] public_origin must be scheme://host[:port]")
    if env != "development" and u.scheme != "https":
        raise ConfigError("[portal] public_origin must be https outside development")

    data_dir = Path(_req(p, "data_dir", str, "portal"))
    if not data_dir.is_absolute() and base_dir is not None:
        data_dir = (base_dir / data_dir).resolve()

    kek = p.get("kek_provider", "local-dev")
    if kek not in KEK_PROVIDERS:
        raise ConfigError("[portal] unknown kek_provider")
    if kek == "local-dev" and env != "development":
        raise ConfigError("[portal] kek_provider local-dev is only allowed in development")
    dev_login = p.get("dev_login", False)
    if dev_login is True and env != "development":
        raise ConfigError("[portal] dev_login is only allowed in development")
    scanner = p.get("scanner", "defender")
    if scanner not in SCANNERS:
        raise ConfigError("[portal] unknown scanner")
    if scanner == "dev-eicar" and env != "development":
        raise ConfigError("[portal] dev-eicar scanner is only allowed in development")
    keystore = p.get("keystore", "os")
    if keystore not in {"os", "memory"} or (keystore == "memory" and env != "development"):
        raise ConfigError("[portal] keystore must be 'os' ('memory' only in development)")
    pgp_mode = p.get("pgp_mode", "off")
    if pgp_mode not in PGP_MODES:
        raise ConfigError("[portal] pgp_mode must be off, prefer or required")
    access_source = p.get("access_source", "managed")
    if access_source not in {"managed", "idp", "domain"}:
        raise ConfigError("[portal] access_source must be domain, managed or idp")
    if access_source == "idp" and mode == "google_oidc":
        raise ConfigError("[portal] google_oidc has no role claims; use access_source = managed")
    if access_source == "idp" and not auth.role_map:
        raise ConfigError("[auth] a role map is required when access_source = idp")
    admins = p.get("bootstrap_admins", [])
    if not isinstance(admins, list) or not all(isinstance(e, str) and EMAIL.match(e) for e in admins):
        raise ConfigError("[portal] bootstrap_admins must be a list of emails")
    for e in admins:
        if e.rsplit("@", 1)[1].lower() not in auth.allowed_domains:
            raise ConfigError("[portal] bootstrap admin outside allowed_domains")

    view = _ints(p.get("view_durations", [15, 30, 60]), "view_durations", 5, 300)
    dvs = p.get("default_view_seconds", 30)
    if dvs not in view:
        raise ConfigError("[portal] default_view_seconds must be one of view_durations")

    def pos(key: str, default: int, hi: int = 10**13) -> int:
        v = p.get(key, default)
        if not isinstance(v, int) or isinstance(v, bool) or v <= 0 or v > hi:
            raise ConfigError(f"[portal] {key} must be a positive integer")
        return v

    port = pos("port", 8080, 65535)
    tpc = p.get("trusted_proxy_count", 0)
    if not isinstance(tpc, int) or not 0 <= tpc <= 5:
        raise ConfigError("[portal] trusted_proxy_count must be 0..5")

    return PortalConfig(
        auth=auth, environment=env, public_origin=origin,
        bind_host=str(p.get("bind_host", "127.0.0.1")), port=port, data_dir=data_dir,
        trusted_proxy_count=tpc, kek_provider=kek, scanner=scanner,
        defender_path=str(p.get("defender_path", PortalConfig.defender_path)),
        dev_login=dev_login is True, keystore=keystore,
        expiry_options=_ints(p.get("expiry_options", [5, 15, 30, 60, 120, 240, 360]), "expiry_options", 1, 43200),
        view_durations=view, default_view_seconds=dvs,
        grant_minutes=pos("grant_minutes", 15, 1440), stepup_seconds=pos("stepup_seconds", 300, 3600),
        pgp_mode=pgp_mode, pgp_key_days=pos("pgp_key_days", 365, 3650),
        access_source=access_source, bootstrap_admins=tuple(dict.fromkeys(canonical_email(e) for e in admins)),
        directory=str(p.get("directory", "local")),
        session_idle_minutes=pos("session_idle_minutes", 15, 240),
        session_absolute_hours=pos("session_absolute_hours", 8, 24),
        max_file_bytes=pos("max_file_bytes", 1024**3),
        max_files_per_share=pos("max_files_per_share", 10, 500),
        max_secret_bytes=pos("max_secret_bytes", 64 * 1024, 1024 * 1024),
        max_recipients=pos("max_recipients", 20, 500),
        requests_per_minute=pos("requests_per_minute", 120),
        auth_requests_per_minute=pos("auth_requests_per_minute", 20),
        pin_max_attempts=pos("pin_max_attempts", 5, 20),
        file_expiry_hours=_ints(p.get("file_expiry_hours", [1, 24, 72, 168]), "file_expiry_hours", 1, 720),
        connection_limit=pos("connection_limit", 100, 10000),
        channel_timeout=pos("channel_timeout", 120, 3600),
    )


def load_config(path: str | os.PathLike | None = None) -> PortalConfig:
    path = path or os.environ.get("SSD_PORTAL_CONFIG")
    if not path:
        raise ConfigError("SSD_PORTAL_CONFIG is not set; refusing to start")
    p = Path(path)
    if not p.is_file():
        raise ConfigError("portal config file not found; refusing to start")
    try:
        raw = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError("portal config is not valid TOML") from exc
    return parse_config(raw, base_dir=p.parent.resolve())


def role_of(name: str) -> Role:
    if name not in _PORTAL_ROLE_NAMES:
        raise ConfigError("unknown role")
    return Role(name)
