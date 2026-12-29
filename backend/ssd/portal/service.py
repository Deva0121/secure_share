"""Portal service layer: the only place that makes authorization decisions (Part B rule 2)."""
from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass

from ..auth.rbac import Permission, Role, permissions_for
from ..core.store import AuditStore
from ..auth.emails import canonical_email
from .config import EMAIL, PortalConfig
from .db import PortalDB

log = logging.getLogger(__name__)


class ServiceError(Exception):
    status = 400
    public = "The request could not be completed."

    def __init__(self, public: str | None = None) -> None:
        super().__init__(public or self.public)
        if public:
            self.public = public


class AuthRequired(ServiceError):
    status = 401
    public = "Sign in to continue."


class Forbidden(ServiceError):
    status = 403
    public = "You do not have permission to do that."


class StepUpRequired(ServiceError):
    status = 401
    public = "Confirm your identity to continue."


class NotFound(ServiceError):
    """Used for both 'does not exist' and 'not allowed' on object access (rule 7)."""
    status = 404
    public = "Not found."


class Invalid(ServiceError):
    status = 400


class Conflict(ServiceError):
    status = 409


class Gone(ServiceError):
    status = 410
    public = "This item is no longer available."


class Locked(ServiceError):
    status = 429

    def __init__(self, public: str, retry_after: int) -> None:
        super().__init__(public)
        self.retry_after = retry_after


@dataclass(frozen=True)
class Actor:
    oid: str
    email: str
    name: str
    roles: tuple[Role, ...]
    auth_time: float
    mfa: bool
    session_hash: str
    dev: bool = False
    ip: str = ""  # where this request came from

    @property
    def perms(self) -> frozenset[Permission]:
        return permissions_for(self.roles)

    def can(self, perm: Permission) -> bool:
        return perm in self.perms

    @property
    def primary_role(self) -> Role:
        for r in (Role.ADMIN, Role.AUDITOR, Role.PRIVILEGED_USER, Role.USER):
            if r in self.roles:
                return r
        return Role.USER


class PortalService:
    def __init__(self, cfg: PortalConfig, db: PortalDB, audit: AuditStore) -> None:
        self.cfg, self.db, self.audit_store = cfg, db, audit

    def require(self, actor: Actor | None, perm: Permission, *, stepup: bool = False) -> Actor:
        if actor is None:
            raise AuthRequired()
        if perm not in actor.perms:
            self.audit("authz.denied", "denied", actor, details={"reason": perm.value})
            raise Forbidden()
        if stepup and not self.is_fresh(actor):
            raise StepUpRequired()
        return actor

    def is_fresh(self, actor: Actor) -> bool:
        return time.time() - actor.auth_time <= self.cfg.stepup_seconds

    def audit(self, event: str, outcome: str, actor: Actor | None = None, ref: str | None = None,
              details: dict | None = None) -> int:
        return self.audit_store.append(event, outcome, actor_oid=actor.oid if actor else None,
                                       actor_upn=actor.email if actor else None, ref=ref, details=details)

    def notify(self, email: str, kind: str, ref: str | None, text: str) -> None:
        self.db.run("INSERT INTO notifications(email, ts, kind, ref, text) VALUES (?,?,?,?,?)",
                    (email, time.time(), kind, ref, text[:300]))

    def notifications(self, actor: Actor, limit: int = 50) -> list[dict]:
        return self.db.all("SELECT * FROM notifications WHERE email=? ORDER BY id DESC LIMIT ?",
                           (actor.email, limit))

    def unread_count(self, actor: Actor) -> int:
        r = self.db.one("SELECT COUNT(*) AS n FROM notifications WHERE email=? AND read=0", (actor.email,))
        return int(r["n"]) if r else 0

    def mark_read(self, actor: Actor) -> None:
        self.db.run("UPDATE notifications SET read=1 WHERE email=?", (actor.email,))

    # ---- shared validation ---------------------------------------------------------------
    def normalise_recipients(self, raw: str, actor: Actor) -> list[str]:
        items = [x.strip() for x in re.split(r"[\s,;]+", raw or "") if x.strip()]
        out: list[str] = []
        for e in items:
            if not EMAIL.match(e):
                raise Invalid("One or more recipient addresses are not valid.")
            e = canonical_email(e)
            if e.rsplit("@", 1)[1] not in self.cfg.auth.allowed_domains:
                raise Invalid("Recipients must use an allowed email domain ("
                              + ", ".join(self.cfg.auth.allowed_domains) + ").")
            if e == actor.email:
                raise Invalid("You cannot add yourself as a recipient.")
            if e not in out:
                out.append(e)
        if not out:
            raise Invalid("Add at least one recipient.")
        if len(out) > self.cfg.max_recipients:
            raise Invalid(f"No more than {self.cfg.max_recipients} recipients.")
        return out
