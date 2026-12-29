"""HTTP hardening: host allowlist, rate limits, CSRF, security headers (Part B rule 8)."""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from dataclasses import replace
from urllib.parse import urlparse

from flask import Flask, abort, g, request

from ..crypto import constant_time_equal, new_token


def content_security_policy(idp_origin: str = "") -> str:
    """Browsers apply form-action to redirects too, so signing in or confirming identity from a form needs the
    configured identity provider's origin, and only that one."""
    return CSP.replace("form-action 'self'", f"form-action 'self' {idp_origin}".rstrip())


CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
SENSITIVE_PREFIXES = ("/auth/", "/secrets/")
AUTH_LIMITED = ("/auth/", "/login")


FORWARDED = ("X-Forwarded-For", "X-Real-IP", "Forwarded", "Via")  # any of these means a proxy passed it on


class RateLimiter:
    """Sliding one-minute window per key."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, per_minute: int) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > 60:
                q.popleft()
            if len(q) >= per_minute:
                return False, int(60 - (now - q[0])) + 1
            q.append(now)
            if len(self._hits) > 50000:  # bound memory
                for k in [k for k, v in self._hits.items() if not v][:10000]:
                    del self._hits[k]
            return True, 0


def install(app: Flask, portal) -> None:
    cfg = portal.cfg
    wa = portal.webauth
    limiter = RateLimiter()
    allowed_hosts = cfg.allowed_hosts()
    state = {"tick": 0.0}
    idp = urlparse(cfg.auth.effective_issuer)
    csp = content_security_policy(f"https://{idp.netloc}" if idp.scheme == "https" and idp.netloc else "")

    @app.before_request
    def _guard():
        if request.host.lower() not in allowed_hosts:
            abort(400)
        ip = request.remote_addr or "unknown"
        ok, retry = limiter.allow("all:" + ip, cfg.requests_per_minute)
        if ok and request.path.startswith(AUTH_LIMITED):
            ok, retry = limiter.allow("auth:" + ip, cfg.auth_requests_per_minute)
        if ok and request.method == "POST" and request.path.endswith("/unlock"):
            ok, retry = limiter.allow("pin:" + ip, 10)
        if not ok:
            g.retry_after = retry
            abort(429)
        if request.path.startswith("/ui/") or request.path == "/healthz":
            return None
        portal.networks.enforce(ip, forwarded=any(h in request.headers for h in FORWARDED))
        if time.time() - state["tick"] > 30:
            state["tick"] = time.time()
            portal.secrets.expire_tick()
            portal.files.expire_tick()
        info = wa.load(request.cookies.get(wa.cookie))
        g.actor = replace(info.actor, ip=request.remote_addr or "") if info else None
        g.csrf = info.csrf if info else None
        if g.csrf is None:
            pre = request.cookies.get(wa.pre_cookie)
            if not pre or len(pre) > 64:
                pre = new_token()
                g.set_pre = pre
            g.csrf = pre
        if request.method == "POST":
            sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
            if not sent or not constant_time_equal(sent, g.csrf):
                portal.svc.audit("http.csrf", "denied", g.actor, details={"path": request.path})
                abort(400)
        return None

    @app.after_request
    def _headers(resp):
        if getattr(g, "set_pre", None):
            resp.set_cookie(wa.pre_cookie, g.set_pre, httponly=True, secure=cfg.https, samesite="Strict", path="/")
        h = resp.headers
        h["Content-Security-Policy"] = csp
        h["X-Content-Type-Options"] = "nosniff"
        h["Referrer-Policy"] = "no-referrer"
        h["X-Frame-Options"] = "DENY"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
        if cfg.https:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.path.startswith("/ui/") and resp.status_code in (200, 304):
            if getattr(g, "keep_asset", False):
                h["Cache-Control"] = "public, max-age=31536000, immutable"
            elif request.path.startswith("/ui/assets/"):
                # Fonts and icons named inside base.css. Checking them on every page would use up the request limit.
                # When one changes, raise its ?r= number in base.css.
                h["Cache-Control"] = "public, max-age=3600"
            else:
                h["Cache-Control"] = "no-cache"
        else:
            h["Cache-Control"] = "no-store"
            h["Pragma"] = "no-cache"
        if resp.status_code == 429 and getattr(g, "retry_after", None):
            h["Retry-After"] = str(g.retry_after)
        h.pop("Server", None)
        return resp
