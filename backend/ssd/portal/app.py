"""Flask application factory and page routes for the Secure Share portal."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import time
from dataclasses import dataclass
from pathlib import Path

from flask import (Blueprint, Flask, Response, abort, current_app, flash, g, jsonify, redirect, render_template,
                   request, send_from_directory, url_for)
from jinja2 import ChoiceLoader, FileSystemLoader
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from .. import __version__
from ..auth.oidc import OidcProvider
from ..auth.rbac import ROLE_LABELS, ROLE_PERMISSIONS, Permission, Role
from ..core.store import AuditStore
from ..keystore import KeyStore, MemoryKeyring
from ..paths import FRONTEND_ROOT
from . import http, reports
from .access_mgmt import ROLE_CHOICES, AccessDirectory
from .config import ConfigError, PortalConfig
from .crypto_store import Vault, get_kek_provider
from .db import PortalDB
from .display import fmt_bytes, fmt_minutes, fmt_ts, mask_email, relative
from .files import FilesService
from .inspection import VERDICTS, InspectionService, runs_code
from .networks import PRIORITIES, TEAMS, VIEWS, NetworkBlocked, NetworkPolicy
from .pgp import KEYRING_SERVICE, SUITE_LABEL, PgpService, pq_available
from .scanner import Scanner, get_scanner
from .secrets import SECRET_TYPES, SecretsService
from .service import (AuthRequired, Conflict, Forbidden, Gone, Invalid, Locked, NotFound, PortalService,
                      ServiceError, StepUpRequired)
from .webauth import WebAuth, bp as auth_bp, safe_next

log = logging.getLogger(__name__)


class Assets:
    """Addresses for styles, scripts and images that change whenever the file does, so a browser can keep a file
    for good yet never pairs a new page with an old stylesheet."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._seen: dict[str, tuple[int, str]] = {}

    def version(self, name: str) -> str:
        path = self.root / name
        changed = path.stat().st_mtime_ns
        known = self._seen.get(name)
        if known is None or known[0] != changed:
            known = (changed, hashlib.sha256(path.read_bytes()).hexdigest()[:12])
            self._seen[name] = known
        return known[1]

    def url(self, name: str) -> str:
        return f"/ui/{name}?v={self.version(name)}"


STATIC_KINDS = {"styles": {".css"}, "scripts": {".js"}, "assets": {".svg", ".png", ".ico", ".woff2"}}


@dataclass
class Portal:
    cfg: PortalConfig
    db: PortalDB
    audit: AuditStore
    svc: PortalService
    access: AccessDirectory
    vault: Vault
    pgp: PgpService
    secrets: SecretsService
    files: FilesService
    scanner: Scanner
    inspection: InspectionService
    networks: NetworkPolicy
    webauth: WebAuth
    keystore: KeyStore


def build_portal(cfg: PortalConfig, *, provider: OidcProvider | None = None, keyring_backend=None,
                 scanner: Scanner | None = None) -> Portal:
    if not cfg.is_dev and not os.environ.get("SSD_OIDC_CLIENT_SECRET"):
        raise ConfigError("SSD_OIDC_CLIENT_SECRET is required outside development")
    if cfg.pgp_mode != "off" and not pq_available():
        raise ConfigError("this build of the cryptography package has no ML-KEM/ML-DSA; reinstall the pinned version")
    kek = get_kek_provider(cfg)  # fails closed for unimplemented providers
    data_dir = Path(cfg.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(data_dir, 0o700)
    except OSError:
        pass
    if keyring_backend is None and cfg.keystore == "memory":
        keyring_backend = MemoryKeyring()
    ks = KeyStore("AmbariCloudSecureShare", keyring_backend)
    pgp_ks = KeyStore(KEYRING_SERVICE, keyring_backend)
    db = PortalDB(data_dir / "portal.sqlite3")
    audit = AuditStore(data_dir / "audit.sqlite3", ks.get_or_create("audit-hmac-key"))
    svc = PortalService(cfg, db, audit)
    access = AccessDirectory(svc)
    access.bootstrap()
    vault = Vault(kek)
    pgp = PgpService(db, pgp_ks, cfg.pgp_key_days)
    scanner = scanner or get_scanner(cfg)
    if provider is None:
        provider = OidcProvider(cfg.auth.effective_issuer, cfg.auth.client_id, list(cfg.auth.scopes))
    inspection = InspectionService(svc, scanner)
    networks = NetworkPolicy(svc)
    return Portal(cfg=cfg, db=db, audit=audit, svc=svc, access=access, vault=vault, pgp=pgp,
                  secrets=SecretsService(svc, vault, pgp, ks.get_or_create("pin-pepper"), inspection),
                  files=FilesService(svc, vault, scanner, pgp, inspection), scanner=scanner,
                  inspection=inspection, networks=networks,
                  webauth=WebAuth(cfg, db, svc, access, provider), keystore=ks)


def create_app(cfg: PortalConfig, **kw) -> Flask:
    portal = build_portal(cfg, **kw)
    app = Flask(__name__, static_folder=None, template_folder=None)
    app.jinja_loader = ChoiceLoader([FileSystemLoader(str(FRONTEND_ROOT / "components")),
                                     FileSystemLoader(str(FRONTEND_ROOT / "pages"))])
    app.secret_key = portal.keystore.get_or_create("flash-cookie-key")
    app.config.update(
        SESSION_COOKIE_NAME=("__Host-" if cfg.https else "") + "ssp_flash", SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=cfg.https, SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=cfg.max_file_bytes * cfg.max_files_per_share + 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=cfg.max_secret_bytes * 2 + 64 * 1024,
        TEMPLATES_AUTO_RELOAD=cfg.is_dev,
    )
    if cfg.trusted_proxy_count:
        n = cfg.trusted_proxy_count
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)  # type: ignore[method-assign]
    app.extensions["ssp"] = portal
    http.install(app, portal)
    app.register_blueprint(auth_bp)
    app.register_blueprint(pages)
    _template_globals(app, portal)
    _error_handlers(app, portal)

    assets = Assets(FRONTEND_ROOT)
    app.jinja_env.globals["asset"] = assets.url

    @app.get("/ui/<kind>/<path:filename>")
    def static_ui(kind: str, filename: str):
        exts = STATIC_KINDS.get(kind)
        if exts is None or Path(filename).suffix.lower() not in exts:
            abort(404)
        resp = send_from_directory(FRONTEND_ROOT / kind, filename, conditional=True)
        # Only the exact current version may be kept. See _headers for the rest.
        g.keep_asset = request.args.get("v") == assets.version(f"{kind}/{filename}")
        return resp

    @app.get("/healthz")
    def healthz():
        return Response("ok", mimetype="text/plain")

    return app


def _template_globals(app: Flask, portal: Portal) -> None:
    # (section, [(label, endpoint, permission)]). The first visible page is where the section tab goes.
    nav = [
        ("Home", [("Home", "pages.dashboard", None)]),
        ("Secrets", [("Share a secret", "pages.secret_new", Permission.CREATE_SECRET),
                     ("Received", "pages.secrets_received", Permission.REQUEST_SECRET),
                     ("Sent", "pages.secrets_sent", Permission.VIEW_OWN),
                     ("Approvals", "pages.approvals", Permission.APPROVE_REQUEST),
                     ("My requests", "pages.my_requests", Permission.REQUEST_SECRET)]),
        ("Files", [("Files", "pages.files", Permission.SHARE_FILES)]),
        ("Audit", [("Scan results", "pages.scans", Permission.VIEW_AUDIT),
                   ("Event log", "pages.audit", Permission.VIEW_AUDIT)]),
        ("Administration", [("People", "pages.admin_access", Permission.GRANT_ACCESS),
                            ("Access history", "pages.admin_access_history", Permission.GRANT_ACCESS),
                            ("Networks", "pages.admin_networks", Permission.MANAGE_NETWORKS),
                            ("Roles", "pages.admin_roles", Permission.VIEW_ROLES),
                            ("Security", "pages.admin_security", Permission.VIEW_SECURITY)]),
        ("Tickets", [("Tickets", "pages.tickets", portal.networks.can_view)]),
        ("Settings", [("Profile", "pages.settings", None), ("Keys", "pages.settings_keys", Permission.MANAGE_KEYS),
                      ("Notifications", "pages.settings_notifications", None)]),
    ]
    # Pages that aren't in the menu themselves, and the menu page they belong to.
    parents = {"pages.secret_create": "pages.secret_new", "pages.secret_detail": "pages.secrets_received",
               "pages.secret_retrieve": "pages.secrets_received", "pages.audit_event": "pages.audit",
               "pages.admin_network_add": "pages.admin_networks",
               "pages.ticket": "pages.tickets"}

    @app.context_processor
    def _ctx():
        actor = g.get("actor")
        here = parents.get(request.endpoint or "", request.endpoint or "")
        sections, subnav, current_section = [], [], ""
        if actor:
            for section, items in nav:
                its = [i for i in items if i[2] is None or (i[2](actor) if callable(i[2]) else actor.can(i[2]))]
                if not its:
                    continue
                if section == "Administration" and not actor.can(Permission.GRANT_ACCESS):
                    section = "Roles"  # auditors only see the role list here
                sections.append((section, its[0][1]))
                if any(i[1] == here for i in its):
                    current_section, subnav = section, its if len(its) > 1 else []
        return {
            "actor": actor, "sections": sections, "subnav": subnav, "current_section": current_section, "here": here,
            "csrf_token": g.get("csrf", ""), "now": time.time(),
            "unread": portal.svc.unread_count(actor) if actor else 0, "version": __version__,
            "environment": portal.cfg.environment, "org": portal.cfg.auth.allowed_domains[0], "role_labels": {r.value: l for r, l in ROLE_LABELS.items()},
            "P": Permission, "year": dt.date.today().year, "runs_code": runs_code,
        }

    app.jinja_env.filters.update(mask_email=mask_email, ts=fmt_ts, bytes=fmt_bytes, duration=fmt_minutes,
                                 rel=lambda t: relative(t, time.time()))


def _error_handlers(app: Flask, portal: Portal) -> None:
    @app.errorhandler(AuthRequired)
    def _auth(e):
        if request.method == "GET":
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        return redirect(url_for("auth.login", m="session_expired"))

    @app.errorhandler(StepUpRequired)
    def _stepup(e):
        # POST actions return to their parent page (/admin/access/grant -> /admin/access) because
        # Referrer-Policy: no-referrer means we never get a Referer to go back to.
        nxt = (request.full_path.rstrip("?") if request.method == "GET"
               else safe_next(request.path.rsplit("/", 1)[0] or "/dashboard"))
        return redirect(url_for("auth.stepup", next=nxt))

    @app.errorhandler(NetworkBlocked)
    def _network(e: NetworkBlocked):
        if request.headers.get("Accept", "").startswith("application/json"):
            return jsonify(error=e.public), e.status
        return render_template("message.html", title="Not an approved network", message=e.public, status=e.status,
                               dead_end=True), e.status

    @app.errorhandler(ServiceError)
    def _svc(e: ServiceError):
        return render_template("message.html", title=_TITLES.get(e.status, "Something went wrong"),
                               message=e.public, status=e.status), e.status

    @app.errorhandler(HTTPException)
    def _http(e: HTTPException):
        code = e.code or 500
        msg = {400: "The request was not valid.", 404: "Not found.", 405: "Not found.",
               413: "The upload is larger than allowed.", 429: "Too many requests. Slow down and try again."}
        code = 404 if code == 405 else code
        return render_template("message.html", title=_TITLES.get(code, "Error"),
                               message=msg.get(code, "The request could not be completed."), status=code), code

    @app.errorhandler(Exception)
    def _any(e: Exception):
        log.exception("unhandled error")
        return render_template("message.html", title="Something went wrong",
                               message="The request could not be completed.", status=500), 500


_TITLES = {400: "Request not valid", 403: "Not allowed", 404: "Not found", 409: "Conflict", 410: "No longer available",
           413: "Too large", 429: "Slow down", 401: "Sign in required"}


def _p() -> Portal:
    return current_app.extensions["ssp"]


def _actor():
    a = g.get("actor")
    if a is None:
        raise AuthRequired()
    return a


def _back(default: str) -> str:
    ref = request.headers.get("Referer", "")
    origin = _p().cfg.public_origin
    for prefix in (origin, request.host_url.rstrip("/")):
        if ref.startswith(prefix + "/"):
            return safe_next(ref[len(prefix):], default)
    return default


def _int(name: str, default: int = 0) -> int:
    try:
        return int(request.form.get(name, default))
    except (TypeError, ValueError):
        return -1


def _flag(name: str) -> bool:
    return request.form.get(name) in ("1", "on", "true", "yes")


pages = Blueprint("pages", __name__)


@pages.get("/")
def index():
    return redirect(url_for("pages.dashboard") if g.get("actor") else url_for("auth.login"))


@pages.get("/dashboard")
def dashboard():
    a = _actor()
    p = _p()
    ctx: dict = {"counts": None, "approvals": [], "received": [], "people": None, "scans": None}
    if a.can(Permission.VIEW_OWN):
        ctx["counts"] = p.secrets.counts(a)
        ctx["approvals"] = p.secrets.approvals(a)[:5]
        ctx["received"] = [r for r in p.secrets.list_received(a) if r["status"] == "active"][:5]
        ctx["files"] = [f for f in p.files.list_received(a) if f["status"] == "active"
                        and f["expires_at"] > time.time()][:5]
    if a.can(Permission.GRANT_ACCESS):
        ctx["people"] = p.access.role_counts(a)
    if a.can(Permission.VIEW_AUDIT):
        ctx["scans"] = p.inspection.counts(a)
        ctx["scanner"] = p.scanner
        ctx["chain_ok"], _ = p.audit.verify_chain()
    ctx["tickets_waiting"] = p.networks.waiting(a)
    return render_template("dashboard/index.html", **ctx)


# ---- secrets ----------------------------------------------------------------------------------
@pages.get("/secrets/new")
def secret_new():
    a = _actor()
    _p().svc.require(a, Permission.CREATE_SECRET)
    return render_template("secrets/new.html", form={}, **_secret_form_ctx())


def _secret_form_ctx() -> dict:
    cfg = _p().cfg
    return {"types": SECRET_TYPES, "expiry_options": cfg.expiry_options, "view_durations": cfg.view_durations,
            "default_view": cfg.default_view_seconds, "pgp_mode": cfg.pgp_mode}


@pages.post("/secrets/new")
def secret_create():
    a = _actor()
    f = request.form
    try:
        created = _p().secrets.create(
            a, name=f.get("name", ""), type=f.get("type", ""), value=f.get("value", ""),
            recipients=f.get("recipients", ""), expires_minutes=_int("expires_minutes"),
            view_seconds=_int("view_seconds"), one_time=_flag("one_time"),
            require_approval=_flag("require_approval"), pin=f.get("pin", ""), generate=_flag("generate_pin"),
            require_fresh_auth=_flag("require_fresh_auth"), allow_copy=_flag("allow_copy"))
    except (Invalid, Conflict) as e:
        keep = {k: v for k, v in f.items() if k not in ("value", "pin", "csrf_token")}
        return render_template("secrets/new.html", form=keep, error=e.public, **_secret_form_ctx()), 400
    # Rendered directly (never via redirect/flash) so the access key is shown once and never stored.
    return render_template("secrets/created.html", secret_id=created.secret_id, access_key=created.access_key)


@pages.get("/secrets/sent")
def secrets_sent():
    return render_template("secrets/sent.html", rows=_p().secrets.list_sent(_actor()))


@pages.get("/secrets/received")
def secrets_received():
    return render_template("secrets/received.html", rows=_p().secrets.list_received(_actor()))


@pages.get("/secrets/<sid>")
def secret_detail(sid: str):
    a = _actor()
    d = _p().secrets.detail(a, sid)
    return render_template("secrets/detail.html", s=d, closed=request.args.get("closed") == "1",
                           fresh=_p().svc.is_fresh(a),
                           here="pages.secrets_sent" if d["is_owner"] else "pages.secrets_received")


def _secret_action(sid: str, fn, ok_msg: str | None = None, dest: str | None = None):
    try:
        fn()
        if ok_msg:
            flash(ok_msg, "ok")
    except Locked as e:
        flash(e.public + (f" Try again in {e.retry_after} s." if e.retry_after else ""), "error")
    except (Invalid, Conflict, Gone) as e:
        flash(e.public, "error")
    return redirect(dest or url_for("pages.secret_detail", sid=sid))


@pages.post("/secrets/<sid>/request")
def secret_request(sid: str):
    a = _actor()
    return _secret_action(sid, lambda: _p().secrets.request(a, sid, request.form.get("justification", "")),
                          "Request sent.")


@pages.post("/secrets/<sid>/approve")
def secret_approve(sid: str):
    a = _actor()
    return _secret_action(sid, lambda: _p().secrets.approve(a, sid, request.form.get("request_id", "")),
                          "Request approved.", _back(url_for("pages.secret_detail", sid=sid)))


@pages.post("/secrets/<sid>/reject")
def secret_reject(sid: str):
    a = _actor()
    return _secret_action(sid, lambda: _p().secrets.reject(a, sid, request.form.get("request_id", "")),
                          "Request rejected.", _back(url_for("pages.secret_detail", sid=sid)))


@pages.post("/secrets/<sid>/unlock")
def secret_unlock(sid: str):
    a = _actor()
    return _secret_action(sid, lambda: _p().secrets.unlock(a, sid, request.form.get("pin", "")), "Access key accepted.")


@pages.post("/secrets/<sid>/revoke")
def secret_revoke(sid: str):
    a = _actor()
    return _secret_action(sid, lambda: _p().secrets.revoke(a, sid), "Secret revoked and destroyed.")


@pages.post("/secrets/<sid>/retrieve")
def secret_retrieve(sid: str):
    a = _actor()
    _p().svc.require(a, Permission.REQUEST_SECRET)  # role-level denial is a plain 403
    try:
        r = _p().secrets.retrieve(a, sid)
    except StepUpRequired:
        return redirect(url_for("auth.stepup", next=url_for("pages.secret_detail", sid=sid)))
    except (Gone, Invalid, Conflict) as e:
        flash(e.public, "error")
        return redirect(url_for("pages.secret_detail", sid=sid))
    except Forbidden as e:
        flash(e.public, "error")
        return redirect(url_for("pages.secret_detail", sid=sid))
    return render_template("secrets/reveal.html", r=r)


@pages.post("/secrets/<sid>/lock")
def secret_lock(sid: str):
    _p().secrets.lock(_actor(), sid)
    if request.headers.get("X-CSRF-Token"):
        return jsonify(ok=True)
    return redirect(url_for("pages.secret_detail", sid=sid, closed=1))


@pages.post("/secrets/<sid>/copied")
def secret_copied(sid: str):
    _p().secrets.copied(_actor(), sid)
    return jsonify(ok=True)


@pages.get("/approvals")
def approvals():
    return render_template("secrets/approvals.html", rows=_p().secrets.approvals(_actor()))


@pages.get("/requests")
def my_requests():
    return render_template("secrets/requests.html", rows=_p().secrets.my_requests(_actor()))


# ---- files ------------------------------------------------------------------------------------
@pages.get("/files")
def files():
    a = _actor()
    p = _p()
    return render_template("files/index.html", sent=p.files.list_sent(a), received=p.files.list_received(a),
                           expiry=p.cfg.file_expiry_hours, max_bytes=p.cfg.max_file_bytes,
                           max_files=p.cfg.max_files_per_share, scanner=p.scanner)


@pages.post("/files/upload")
def files_upload():
    a = _actor()
    wants_json = request.headers.get("Accept", "").startswith("application/json")
    up = [(fs.filename or "", fs.stream) for fs in request.files.getlist("files")]
    try:
        results = _p().files.upload(a, up, request.form.get("recipients", ""), _int("expires_hours"))
    except (Invalid, Conflict) as e:
        if wants_json:
            return jsonify(error=e.public), e.status
        flash(e.public, "error")
        return redirect(url_for("pages.files"))
    if wants_json:
        return jsonify(results=[{"name": r.name, "ok": r.ok, "verdict": r.verdict, "message": r.message}
                                for r in results])
    for r in results:
        flash(r.message, "ok" if r.ok else "error")
    return redirect(url_for("pages.files"))


@pages.post("/files/<fid>/download")
def file_download(fid: str):
    d = _p().files.download(_actor(), fid)
    safe = d.filename.encode("ascii", "replace").decode().replace('"', "_")
    from urllib.parse import quote
    return Response(d.chunks, mimetype="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename=\"{safe}\"; filename*=UTF-8''{quote(d.filename)}",
        "Content-Length": str(d.size)}, direct_passthrough=True)


@pages.post("/files/<fid>/revoke")
def file_revoke(fid: str):
    try:
        _p().files.revoke(_actor(), fid)
        flash("File revoked and deleted.", "ok")
    except Conflict as e:
        flash(e.public, "error")
    return redirect(url_for("pages.files"))


# ---- audit ------------------------------------------------------------------------------------
def _audit_filters() -> dict:
    src = request.values

    def day(name: str, end: bool = False):
        v = src.get(name, "")
        try:
            d = dt.datetime.strptime(v, "%Y-%m-%d").replace(tzinfo=dt.timezone.utc)
            return d.timestamp() + (86399 if end else 0)
        except ValueError:
            return None
    return {"since": day("since"), "until": day("until", True), "event": src.get("event") or None,
            "actor": src.get("actor") or None, "outcome": src.get("outcome") or None}


@pages.get("/audit")
def audit():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.VIEW_AUDIT, stepup=True)
    f = _audit_filters()
    rows = p.audit.query(**f, limit=500)
    ok, bad = p.audit.verify_chain()
    p.svc.audit("audit.view", "success", a, details={"count": len(rows)})
    return render_template("audit/index.html", rows=rows, chain_ok=ok, first_bad=bad, args=request.args,
                           events=p.audit.distinct_events(), can_export=a.can(Permission.EXPORT_AUDIT))


@pages.get("/audit/events/<int:eid>")
def audit_event(eid: int):
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.VIEW_AUDIT, stepup=True)
    e = p.audit.get(eid)
    if e is None:
        raise NotFound()
    return render_template("audit/event.html", e=e, details=json.loads(e["details_json"] or "{}"))


@pages.post("/audit/export")
def audit_export():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.EXPORT_AUDIT, stepup=True)
    fmt = request.form.get("format", "csv")
    if fmt not in ("csv", "xlsx", "pdf"):
        raise Invalid("Unknown export format.")
    rows = reports.rows_for_export(p.audit.query(**_audit_filters(), limit=10000))
    body = {"csv": reports.to_csv, "xlsx": reports.to_xlsx, "pdf": reports.to_pdf}[fmt](rows)
    mime = {"csv": "text/csv", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "pdf": "application/pdf"}[fmt]
    p.svc.audit("audit.export", "success", a, details={"format": fmt, "count": len(rows)})
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response(body, mimetype=mime,
                    headers={"Content-Disposition": f'attachment; filename="secure-share-audit-{stamp}.{fmt}"'})


@pages.get("/audit/scans")
def scans():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.VIEW_AUDIT, stepup=True)
    verdict = request.args.get("result") if request.args.get("result") in VERDICTS else None
    rows = p.inspection.results(a, verdict)
    p.svc.audit("scans.view", "success", a, details={"count": len(rows)})
    return render_template("audit/scans.html", rows=rows, verdict=verdict, counts=p.inspection.counts(a),
                           can_export=a.can(Permission.EXPORT_AUDIT))


@pages.post("/audit/scans/export")
def scans_export():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.EXPORT_AUDIT, stepup=True)
    rows = reports.scan_rows(p.inspection.results(a, request.form.get("result"), limit=10000))
    p.svc.audit("scans.export", "success", a, details={"format": "csv", "count": len(rows)})
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Response(reports.to_csv(rows, reports.SCAN_COLUMNS), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="secure-share-scans-{stamp}.csv"'})


# ---- admin ------------------------------------------------------------------------------------
@pages.get("/admin/access")
def admin_access():
    a = _actor()
    p = _p()
    return render_template("admin/access.html", rows=p.access.list(a), roles=ROLE_CHOICES, people=p.access.role_counts(a),
                           access_source=p.cfg.access_source, domains=p.cfg.auth.allowed_domains, fresh=p.svc.is_fresh(a),
                           approvers=p.networks.approvers(a), teams=TEAMS)


@pages.post("/admin/security/test-scanner")
def admin_test_scanner():
    p = _p()
    checks = p.inspection.self_test(_actor(), p.files.quarantine)
    failed = [label for label, ok in checks if not ok]
    if failed:
        flash(f"{p.scanner.label} failed: {', '.join(failed).lower()}. Sharing stays blocked where it can't inspect.",
              "error")
    else:
        flash(f"{p.scanner.label} passed all {len(checks)} checks.", "ok")
    return redirect(url_for("pages.admin_security"))


@pages.post("/admin/access/grant")
def admin_grant():
    a = _actor()
    days = _int("expires_days", 0)
    try:
        _p().access.grant(a, request.form.get("email", ""), request.form.get("role", ""),
                          days if days > 0 else None, request.form.get("justification", ""),
                          request.form.get("ticket", "").strip()[:64] or None)
        flash("Access granted.", "ok")
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.admin_access"))


@pages.post("/admin/access/status")
def admin_status():
    a = _actor()
    try:
        _p().access.set_status(a, request.form.get("email", ""), request.form.get("action", ""),
                               request.form.get("justification", ""))
        flash("Access updated.", "ok")
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.admin_access"))


@pages.get("/admin/access/history")
def admin_access_history():
    return render_template("admin/access_history.html", rows=_p().access.history(_actor()))


@pages.post("/admin/access/approver")
def admin_approver():
    a, n, email = _actor(), _p().networks, request.form.get("email", "")
    try:
        if request.form.get("action") == "remove":
            n.remove_approver(a, email)
            flash(f"{email} no longer approves network tickets.", "ok")
        else:
            n.set_approver(a, email, request.form.get("team", ""))
            flash("Approver saved.", "ok")
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.admin_access") + "#approvers")


def _networks_page(form=None, status: int = 200):
    a = _actor()
    n = _p().networks
    return render_template("admin/networks.html", rows=n.list(a), ip=a.ip, missing=n.missing_teams(a),
                           open_tickets=[t for t in n.tickets(a) if t["status"] == "pending"], form=form or {},
                           priorities=PRIORITIES), status


@pages.get("/admin/networks")
def admin_networks():
    return _networks_page()


@pages.post("/admin/networks/add")
def admin_network_add():
    f = request.form
    try:
        number = _p().networks.request_add(_actor(), f.get("network", ""), f.get("label", ""), f.get("reason", ""),
                                             f.get("priority", "medium"))
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
        return _networks_page(f, e.status)
    flash(f"{number} was created. Nothing changes until a manager and the firewall team approve it.", "ok")
    return redirect(url_for("pages.admin_networks"))


@pages.post("/admin/networks/remove")
def admin_network_remove():
    try:
        number = _p().networks.request_remove(_actor(), _int("id", -1), request.form.get("reason", ""))
        flash(f"{number} was created. Nothing changes until a manager and the firewall team approve it.", "ok")
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.admin_networks"))


# ---- tickets ----------------------------------------------------------------------------------
@pages.get("/tickets")
def tickets():
    n, a = _p().networks, _actor()
    rows = n.tickets(a)
    groups = {"open": [t for t in rows if t["status"] == "pending"], "closed": [t for t in rows if t["status"] != "pending"],
              "mine": [t for t in rows if t["mine"] and t["status"] == "pending"], "all": rows}
    views = {k: v for k, v in VIEWS.items() if k != "mine" or n.can_work(a)}
    show = request.args.get("show") if request.args.get("show") in views else "open"
    return render_template("tickets/index.html", rows=groups[show], show=show, views=views,
                           counts={k: len(v) for k, v in groups.items()})


@pages.get("/tickets/<int:tid>")
def ticket(tid: int):
    return render_template("tickets/detail.html", t=_p().networks.ticket(_actor(), tid), priorities=PRIORITIES)


@pages.post("/tickets/<int:tid>/comment")
def ticket_comment(tid: int):
    try:
        _p().networks.comment(_actor(), tid, request.form.get("text", ""))
        flash("Comment added.", "ok")
    except Invalid as e:
        flash(e.public, "error")
    return redirect(url_for("pages.ticket", tid=tid) + "#activity")


@pages.post("/tickets/<int:tid>/update")
def ticket_update(tid: int):
    try:
        changed = _p().networks.update_ticket(_actor(), tid, request.form.get("priority", ""), request.form.get("assignee", ""))
        flash("Ticket updated." if changed else "Nothing was different, so nothing changed.", "ok")
    except (Invalid, Conflict) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.ticket", tid=tid))


@pages.post("/tickets/<int:tid>/decide")
def ticket_decide(tid: int):
    decision = request.form.get("decision")
    if decision not in ("approve", "reject"):
        abort(400)
    try:
        o = _p().networks.decide(_actor(), tid, decision == "approve", request.form.get("note", ""))
        flash({"pending": f"Your approval is saved. {o.number} needs one more.",
               "approved": f"{o.number} is approved. {o.shown} was {'added' if o.action == 'add' else 'removed'}.",
               "rejected": f"{o.number} was rejected. Nothing changed."}[o.status], "ok")
    except (Invalid, Conflict, Forbidden) as e:
        flash(e.public, "error")
    return redirect(url_for("pages.ticket", tid=tid))


@pages.post("/tickets/<int:tid>/cancel")
def ticket_cancel(tid: int):
    try:
        flash(f"{_p().networks.cancel(_actor(), tid)} was cancelled.", "ok")
    except Conflict as e:
        flash(e.public, "error")
    return redirect(url_for("pages.ticket", tid=tid))


@pages.get("/admin/roles")
def admin_roles():
    a = _actor()
    _p().svc.require(a, Permission.VIEW_ROLES)
    roles = [Role.USER, Role.ADMIN, Role.AUDITOR]
    return render_template("admin/roles.html", roles=roles, perms=list(Permission), matrix=ROLE_PERMISSIONS)


@pages.get("/admin/security")
def admin_security():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.VIEW_SECURITY)
    ok, bad = p.audit.verify_chain()
    report = None
    rp = Path(p.cfg.data_dir) / "security-scan" / "report.json"
    if rp.is_file():
        try:
            report = json.loads(rp.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            report = None
    checks = [
        ("Environment", p.cfg.environment, p.cfg.environment == "production"),
        ("Key encryption provider", p.cfg.kek_provider, p.cfg.kek_provider != "local-dev"),
        ("Malware scanner", f"{p.scanner.label} {p.scanner.version()} ({'available' if p.scanner.available() else 'not found'})",
         p.scanner.name == "defender" and p.scanner.available()),
        ("Developer sign-in", "enabled" if p.cfg.dev_login_enabled() else "disabled", not p.cfg.dev_login_enabled()),
        ("HTTPS origin", p.cfg.public_origin, p.cfg.https),
        ("Audit chain", "intact" if ok else f"broken at event {bad}", ok),
        ("Access source", p.cfg.access_source, True),
        ("MFA required at IdP", "yes" if p.cfg.auth.require_mfa else "no", p.cfg.auth.require_mfa),
        ("Recipient sealing", p.cfg.pgp_mode, p.cfg.pgp_mode != "off"),
        ("Post-quantum sealing", SUITE_LABEL if p.cfg.pgp_mode != "off" else "off", p.cfg.pgp_mode != "off"),
    ]
    return render_template("admin/security.html", checks=checks, report=report, scanner=p.scanner,
                           engine=p.scanner.status())


# ---- settings ---------------------------------------------------------------------------------
@pages.get("/settings")
def settings():
    a = _actor()
    return render_template("settings/profile.html", fresh=_p().svc.is_fresh(a))


@pages.get("/settings/keys")
def settings_keys():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.MANAGE_KEYS)
    return render_template("settings/keys.html", key=p.pgp.public(a.email), pgp_mode=p.cfg.pgp_mode,
                           suite=SUITE_LABEL)


@pages.post("/settings/keys/generate")
def settings_keys_generate():
    a = _actor()
    p = _p()
    p.svc.require(a, Permission.MANAGE_KEYS, stepup=True)
    k = p.pgp.generate(a.email)
    p.svc.audit("keys.generate", "success", a)
    flash(f"New sealing keys created. Fingerprint {k.fingerprint[:16]}…", "ok")
    return redirect(url_for("pages.settings_keys"))


@pages.get("/settings/notifications")
def settings_notifications():
    a = _actor()
    return render_template("settings/notifications.html", rows=_p().svc.notifications(a))


@pages.post("/settings/notifications/read")
def settings_notifications_read():
    _p().svc.mark_read(_actor())
    return redirect(url_for("pages.settings_notifications"))
