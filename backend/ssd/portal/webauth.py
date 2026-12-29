"""Server-side sessions, OIDC sign-in, step-up and the gated dev login."""
from __future__ import annotations

import hashlib
import logging
import os
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from flask import Blueprint, abort, current_app, g, redirect, render_template, request, url_for

from ..auth.emails import canonical_email
from ..auth.messages import safe
from ..auth.oidc import OidcError, OidcProvider
from ..auth.rbac import PORTAL_ROLES, Role
from ..auth.tokens import TokenError, TokenRules, validate_id_token
from ..crypto import constant_time_equal, new_token
from .access_mgmt import AccessDenied, AccessDirectory
from .config import EMAIL, PortalConfig
from .db import PortalDB
from .display import mask_email
from .service import Actor, PortalService

log = logging.getLogger(__name__)
PENDING_TTL = 600


def h(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def safe_next(value: str | None, default: str = "/dashboard") -> str:
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return default
    if urlparse(value).netloc:
        return default
    return value


@dataclass
class SessionInfo:
    actor: Actor
    csrf: str


class WebAuth:
    def __init__(self, cfg: PortalConfig, db: PortalDB, svc: PortalService, access: AccessDirectory,
                 provider: OidcProvider | None) -> None:
        self.cfg, self.db, self.svc, self.access, self.provider = cfg, db, svc, access, provider
        p = "__Host-" if cfg.https else ""
        self.cookie = p + "ssp_session"
        self.pre_cookie = p + "ssp_pre"
        self.oidc_cookie = p + "ssp_oidc"

    # ---- sessions --------------------------------------------------------------------------
    def load(self, raw: str | None) -> SessionInfo | None:
        if not raw or len(raw) > 128:
            return None
        row = self.db.one("SELECT * FROM sessions WHERE id_hash=?", (h(raw),))
        if row is None:
            return None
        now = time.time()
        idle = now - row["last_seen"] > self.cfg.session_idle_minutes * 60
        absolute = now - row["created_at"] > self.cfg.session_absolute_hours * 3600
        if idle or absolute or (self.cfg.access_source in ("managed", "domain")
                                and not self.access.still_active(row["upn"])):
            self.db.run("DELETE FROM sessions WHERE id_hash=?", (row["id_hash"],))
            self.svc.audit("session.end", "success", details={"reason": "idle" if idle else
                                                               "absolute" if absolute else "access_revoked"})
            return None
        if now - row["last_seen"] > 15:
            self.db.run("UPDATE sessions SET last_seen=? WHERE id_hash=?", (now, row["id_hash"]))
        roles = tuple(Role(r) for r in row["roles"].split(",") if r)
        actor = Actor(oid=row["oid"], email=row["upn"], name=row["name"], roles=roles,
                      auth_time=row["auth_time"], mfa=bool(row["mfa"]), session_hash=row["id_hash"],
                      dev=bool(row["dev"]))
        return SessionInfo(actor, row["csrf"])

    def create(self, *, oid: str, email: str, name: str, roles: tuple[Role, ...], auth_time: float,
               mfa: bool, dev: bool) -> str:
        raw = new_token()
        now = time.time()
        self.db.run("INSERT INTO sessions(id_hash, oid, upn, name, roles, csrf, created_at, last_seen, auth_time,"
                    " mfa, dev) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (h(raw), oid, email, name[:120], ",".join(r.value for r in roles), new_token(), now, now,
                     auth_time, int(mfa), int(dev)))
        self.db.run("DELETE FROM sessions WHERE last_seen < ?", (now - self.cfg.session_absolute_hours * 3600,))
        return raw

    def destroy(self, raw: str | None) -> None:
        if raw:
            self.db.run("DELETE FROM sessions WHERE id_hash=?", (h(raw),))

    def cookie_kwargs(self, max_age: int | None = None) -> dict:
        return {"httponly": True, "secure": self.cfg.https, "samesite": "Lax", "path": "/", "max_age": max_age}

    # ---- identity -> roles -------------------------------------------------------------------
    def resolve_roles(self, email: str, oid: str, idp_roles: tuple[Role, ...]) -> tuple[Role, ...]:
        if self.cfg.access_source in ("managed", "domain"):
            return (self.access.resolve(email, oid, auto_provision=self.cfg.access_source == "domain"),)
        if not idp_roles:
            raise AccessDenied()
        return idp_roles

    def token_rules(self) -> TokenRules:
        a = self.cfg.auth
        return TokenRules(issuer=a.effective_issuer, audience=a.client_id, allowed_domains=a.allowed_domains,
                          mode=a.mode, tenant_id=a.tenant_id or None, role_map=a.role_map,
                          require_role=self.cfg.access_source == "idp", require_mfa=a.require_mfa)

    @property
    def redirect_uri(self) -> str:
        return self.cfg.public_origin + "/auth/callback"


bp = Blueprint("auth", __name__)


def _wa() -> WebAuth:
    return current_app.extensions["ssp"].webauth


def _client_secret() -> str | None:
    return os.environ.get("SSD_OIDC_CLIENT_SECRET") or None


@bp.get("/login")
def login():
    if g.get("actor"):
        return redirect(url_for("pages.dashboard"))
    wa = _wa()
    return render_template("auth/login.html", next=safe_next(request.args.get("next")),
                           dev_login=wa.cfg.dev_login_enabled(), idp_mode=wa.cfg.access_source == "idp",
                           message=safe(request.args["m"]) if request.args.get("m") else None,
                           provider_name=wa.cfg.auth.provider_name, require_mfa=wa.cfg.auth.require_mfa,
                           domains=wa.cfg.auth.allowed_domains)


def _start(purpose: str, next_url: str, hint: str | None = None):
    wa = _wa()
    if wa.provider is None:
        abort(404)
    extra = {"login_hint": hint} if hint else {}
    if purpose == "stepup":
        extra = {"prompt": "login", "max_age": 0, "acr_values": wa.cfg.auth.acr_values or None,
                 "login_hint": g.actor.email}
    try:
        req = wa.provider.begin(wa.redirect_uri, **extra)
    except OidcError:
        log.warning("oidc begin failed")
        wa.svc.audit("auth.start", "failure", details={"reason": "idp_unreachable", "purpose": purpose})
        return render_template("auth/login.html", message=safe("signin_failed"), next=next_url,
                               dev_login=wa.cfg.dev_login_enabled(), idp_mode=wa.cfg.access_source == "idp",
                               provider_name=wa.cfg.auth.provider_name, require_mfa=wa.cfg.auth.require_mfa,
                               domains=wa.cfg.auth.allowed_domains), 503
    raw = new_token()
    wa.db.run("INSERT INTO oidc_pending(id_hash, state, nonce, verifier, created_at, purpose, next_url, session_hash)"
              " VALUES (?,?,?,?,?,?,?,?)", (h(raw), req.state, req.nonce, req.verifier, time.time(), purpose,
                                            next_url, g.actor.session_hash if g.get("actor") else None))
    wa.db.run("DELETE FROM oidc_pending WHERE created_at < ?", (time.time() - PENDING_TTL,))
    resp = redirect(req.url)
    resp.set_cookie(wa.oidc_cookie, raw, **wa.cookie_kwargs(PENDING_TTL))
    return resp


@bp.get("/auth/start")
def start():
    return _start("login", safe_next(request.args.get("next")))


@bp.post("/auth/start")
def start_with_email():
    """Same sign-in, with the email passed on so the identity provider can pre-fill it. It proves nothing here."""
    wa = _wa()
    nxt = safe_next(request.form.get("next"))
    email = (request.form.get("email") or "").strip().lower()
    if len(email) > 254 or not EMAIL.match(email) or email.rsplit("@", 1)[1] not in wa.cfg.auth.allowed_domains:
        return render_template("auth/login.html", next=nxt, dev_login=wa.cfg.dev_login_enabled(),
                               message=f"Use your {wa.cfg.auth.allowed_domains[0]} email address.",
                               idp_mode=wa.cfg.access_source == "idp", provider_name=wa.cfg.auth.provider_name,
                               require_mfa=wa.cfg.auth.require_mfa, domains=wa.cfg.auth.allowed_domains), 400
    return _start("login", nxt, email)


@bp.get("/auth/stepup")
def stepup():
    if not g.get("actor"):
        return redirect(url_for("auth.login", next=request.full_path))
    nxt = safe_next(request.args.get("next"))
    wa = _wa()
    if wa.cfg.dev_login_enabled() and g.actor.dev:
        return render_template("auth/stepup.html", next=nxt)
    return _start("stepup", nxt)


@bp.get("/auth/callback")
def callback():
    wa = _wa()
    raw = request.cookies.get(wa.oidc_cookie)
    pending = wa.db.one("SELECT * FROM oidc_pending WHERE id_hash=?", (h(raw),)) if raw else None
    state = request.args.get("state", "")
    if pending is None or not state or not constant_time_equal(state, pending["state"]):
        wa.svc.audit("auth.callback", "denied", details={"reason": "state_mismatch"})
        return _fail(wa, 400)
    wa.db.run("DELETE FROM oidc_pending WHERE id_hash=?", (pending["id_hash"],))  # single use
    if time.time() - pending["created_at"] > PENDING_TTL or request.args.get("error") or not request.args.get("code"):
        wa.svc.audit("auth.callback", "denied", details={"reason": "idp_error_or_expired"})
        return _fail(wa, 400)
    try:
        tokens = wa.provider.exchange(request.args["code"], pending["verifier"], wa.redirect_uri, _client_secret())
        try:
            ident = validate_id_token(tokens["id_token"], wa.provider.jwks(), wa.token_rules(), pending["nonce"])
        except TokenError as exc:
            if "signing key" not in str(exc):
                raise
            ident = validate_id_token(tokens["id_token"], wa.provider.jwks(force=True), wa.token_rules(),
                                      pending["nonce"])
    except (OidcError, TokenError) as exc:
        log.warning("sign-in rejected: %s", exc)
        wa.svc.audit("auth.callback", "denied", details={"reason": str(exc)[:80]})
        return _fail(wa, 401)

    if pending["purpose"] == "stepup":
        cur = wa.load(request.cookies.get(wa.cookie))
        if (cur is None or cur.actor.session_hash != pending["session_hash"] or cur.actor.oid != ident.oid
                or ident.auth_time < pending["created_at"] - 120):
            wa.svc.audit("auth.stepup", "denied", details={"reason": "identity_or_freshness"})
            return _fail(wa, 401)
        wa.db.run("UPDATE sessions SET auth_time=?, mfa=? WHERE id_hash=?",
                  (float(ident.auth_time), int(ident.mfa), cur.actor.session_hash))
        wa.svc.audit("auth.stepup", "success", cur.actor)
        resp = redirect(safe_next(pending["next_url"]))
        resp.delete_cookie(wa.oidc_cookie, path="/")
        return resp

    try:
        roles = wa.resolve_roles(ident.upn, ident.oid, ident.roles)
    except AccessDenied:
        wa.svc.audit("auth.login", "denied", details={"reason": "no_access_grant", "target": mask_email(ident.upn)})
        resp = current_app.make_response((render_template("auth/access_required.html",
                                                          email=mask_email(ident.upn)), 403))
        resp.delete_cookie(wa.oidc_cookie, path="/")
        return resp
    wa.destroy(request.cookies.get(wa.cookie))  # rotate: never reuse a pre-login session id
    sid = wa.create(oid=ident.oid, email=ident.upn, name=ident.display_name, roles=roles,
                    auth_time=float(ident.auth_time), mfa=ident.mfa, dev=False)
    actor = wa.load(sid).actor
    wa.svc.audit("auth.login", "success", actor, details={"mode": wa.cfg.auth.mode, "role": roles[0].value})
    resp = redirect(safe_next(pending["next_url"]))
    resp.set_cookie(wa.cookie, sid, **wa.cookie_kwargs())
    resp.delete_cookie(wa.oidc_cookie, path="/")
    return resp


def _fail(wa: WebAuth, status: int):
    resp = current_app.make_response((render_template("auth/login.html", message=safe("signin_failed"),
                                                      next="/dashboard", dev_login=wa.cfg.dev_login_enabled(),
                                                      idp_mode=wa.cfg.access_source == "idp",
                                                      provider_name=wa.cfg.auth.provider_name, require_mfa=wa.cfg.auth.require_mfa,
                               domains=wa.cfg.auth.allowed_domains), status))
    resp.delete_cookie(wa.oidc_cookie, path="/")
    return resp


@bp.post("/auth/logout")
def logout():
    wa = _wa()
    if g.get("actor"):
        wa.svc.audit("auth.logout", "success", g.actor)
    wa.destroy(request.cookies.get(wa.cookie))
    resp = redirect(url_for("auth.signed_out"))
    resp.delete_cookie(wa.cookie, path="/")
    return resp


@bp.get("/auth/signed-out")
def signed_out():
    return render_template("auth/signed_out.html")


@bp.post("/auth/dev-login")
def dev_login():
    wa = _wa()
    if not wa.cfg.dev_login_enabled():
        abort(404)
    email = (request.form.get("email") or "").strip()
    email = canonical_email(email) if EMAIL.match(email) else ""
    if not email or email.rsplit("@", 1)[1] not in wa.cfg.auth.allowed_domains:
        return render_template("auth/login.html", message=safe("signin_failed"), next="/dashboard",
                               dev_login=True, idp_mode=wa.cfg.access_source == "idp", provider_name=wa.cfg.auth.provider_name, require_mfa=wa.cfg.auth.require_mfa,
                               domains=wa.cfg.auth.allowed_domains), 400
    oid = "dev-" + hashlib.sha256(email.encode()).hexdigest()[:24]
    idp_roles: tuple[Role, ...] = ()
    if wa.cfg.access_source == "idp":
        try:
            r = Role(request.form.get("role", "user"))
        except ValueError:
            abort(400)
        idp_roles = (r,)
    elif wa.cfg.access_source == "domain" and request.form.get("role"):
        try:
            chosen = Role(request.form["role"])
        except ValueError:
            abort(400)
        if chosen not in PORTAL_ROLES:
            abort(400)
        wa.access.dev_role(email, chosen)
    try:
        roles = wa.resolve_roles(email, oid, idp_roles)
    except AccessDenied:
        wa.svc.audit("auth.login", "denied", details={"reason": "no_access_grant", "mode": "dev",
                                                      "target": mask_email(email)})
        return render_template("auth/access_required.html", email=mask_email(email)), 403
    wa.destroy(request.cookies.get(wa.cookie))
    name = email.split("@")[0].replace(".", " ").title()
    sid = wa.create(oid=oid, email=email, name=name, roles=roles, auth_time=time.time(), mfa=True, dev=True)
    actor = wa.load(sid).actor
    wa.svc.audit("auth.login", "success", actor, details={"mode": "dev", "role": roles[0].value})
    resp = redirect(safe_next(request.form.get("next")))
    resp.set_cookie(wa.cookie, sid, **wa.cookie_kwargs())
    return resp


@bp.post("/auth/dev-stepup")
def dev_stepup():
    wa = _wa()
    if not wa.cfg.dev_login_enabled() or not g.get("actor") or not g.actor.dev:
        abort(404)
    wa.db.run("UPDATE sessions SET auth_time=? WHERE id_hash=?", (time.time(), g.actor.session_hash))
    wa.svc.audit("auth.stepup", "success", g.actor, details={"mode": "dev"})
    return redirect(safe_next(request.form.get("next")))
