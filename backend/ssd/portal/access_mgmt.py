"""Managed access directory: who may enter the portal, and with which role."""
from __future__ import annotations

import time

from ..auth.rbac import Permission, Role
from ..auth.emails import canonical_email
from .config import EMAIL
from .display import mask_email
from .service import Actor, Conflict, Invalid, PortalService

ROLE_CHOICES = (Role.USER, Role.ADMIN, Role.AUDITOR)


class AccessDenied(Exception):
    pass


class AccessDirectory:
    def __init__(self, svc: PortalService) -> None:
        self.svc = svc
        self.db = svc.db
        self.cfg = svc.cfg

    def bootstrap(self) -> None:
        now = time.time()
        for email in self.cfg.bootstrap_admins:
            if self.db.one("SELECT 1 FROM app_access WHERE email=?", (email,)) is None:
                self.db.run("INSERT INTO app_access(email, role, status, granted_by, granted_at,"
                            " justification) VALUES (?,?,?,?,?,?)",
                            (email, Role.ADMIN.value, "active", "bootstrap", now, "bootstrap admin"))
                self._history(email, "bootstrap", Role.ADMIN.value, "system", "bootstrap admin", None)
                self.svc.audit("access.bootstrap", "success", details={"target": mask_email(email),
                                                                      "role": Role.ADMIN.value})

    def resolve(self, email: str, oid: str, *, auto_provision: bool = False) -> Role:
        """Return the role for a sign-in, or raise AccessDenied.

        managed mode: default deny; only explicit active grants get in.
        domain mode (auto_provision): any verified user of an allowed domain gets the 'user' role on
        first sign-in. Explicit grants still decide admin/auditor, and disabled/revoked users stay out.
        """
        domain = email.rsplit("@", 1)[-1]
        if domain not in self.cfg.auth.allowed_domains:
            raise AccessDenied()  # defence in depth; token validation already checks this
        row = self.db.one("SELECT * FROM app_access WHERE email=?", (email,))
        if row is None and auto_provision:
            self.db.run("INSERT OR IGNORE INTO app_access(email, oid, role, status, granted_by, granted_at,"
                        " justification) VALUES (?,?,?,?,?,?,?)",
                        (email, oid, Role.USER.value, "active", "auto:domain", time.time(),
                         f"verified {domain} user"))
            self._history(email, "auto_provision", Role.USER.value, "system", f"verified {domain} user", None)
            self.svc.audit("access.auto_provision", "success",
                           details={"target": mask_email(email), "role": Role.USER.value})
            row = self.db.one("SELECT * FROM app_access WHERE email=?", (email,))
        if row is None or row["status"] not in ("active", "expired"):
            raise AccessDenied()
        expired = row["status"] == "expired" or (row["expires_at"] and row["expires_at"] < time.time())
        if expired:
            if auto_provision:
                # A time-limited elevated role ran out: fall back to a standard user, don't lock them out.
                self.db.run("UPDATE app_access SET role=?, status='active', expires_at=NULL WHERE email=?",
                            (Role.USER.value, email))
                self._history(email, "expired_to_user", Role.USER.value, "system", None, None)
                row = self.db.one("SELECT * FROM app_access WHERE email=?", (email,))
            else:
                self.db.run("UPDATE app_access SET status='expired' WHERE email=?", (email,))
                self._history(email, "expired", row["role"], "system", None, None)
                raise AccessDenied()
        if row["oid"] and row["oid"] != oid:
            raise AccessDenied()  # mailbox re-used by a different directory object
        if not row["oid"]:
            self.db.run("UPDATE app_access SET oid=? WHERE email=? AND oid IS NULL", (oid, email))
        return Role(row["role"])

    def dev_role(self, email: str, role: Role) -> None:
        """Development sign-in only (the caller checks all three switches): try the portal in any role."""
        now = time.time()
        self.db.run("INSERT INTO app_access(email, role, status, granted_by, granted_at, justification)"
                    " VALUES (?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET role=excluded.role, status='active',"
                    " expires_at=NULL, granted_by=excluded.granted_by, granted_at=excluded.granted_at,"
                    " justification=excluded.justification",
                    (email, role.value, "active", "dev:sign-in", now, "developer sign-in"))
        self._history(email, "dev_role", role.value, "system", "developer sign-in", None)
        self.end_sessions(email)
        self.svc.audit("access.dev_role", "success", details={"target": mask_email(email), "role": role.value})

    def role_counts(self, actor: Actor) -> dict[str, int]:
        self.svc.require(actor, Permission.GRANT_ACCESS)
        out = {r.value: 0 for r in ROLE_CHOICES}
        for r in self.db.all("SELECT role, COUNT(*) n FROM app_access WHERE status='active' GROUP BY role"):
            out[r["role"]] = r["n"]
        return out

    def still_active(self, email: str) -> bool:
        row = self.db.one("SELECT status, expires_at FROM app_access WHERE email=?", (email,))
        return bool(row and row["status"] == "active" and (not row["expires_at"] or row["expires_at"] >= time.time()))

    def list(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.GRANT_ACCESS)
        return self.db.all("SELECT * FROM app_access ORDER BY status, email")

    def history(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.GRANT_ACCESS)
        return self.db.all("SELECT * FROM access_history ORDER BY id DESC LIMIT 500")

    def grant(self, actor: Actor, email: str, role: str, expires_days: int | None,
              justification: str, ticket: str | None) -> None:
        self.svc.require(actor, Permission.GRANT_ACCESS, stepup=True)
        email = (email or "").strip()
        if EMAIL.match(email):
            email = canonical_email(email)
        if not EMAIL.match(email) or email.rsplit("@", 1)[1] not in self.cfg.auth.allowed_domains:
            raise Invalid("Enter a valid address in an allowed domain.")
        try:
            r = Role(role)
        except ValueError:
            raise Invalid("Choose a valid role.") from None
        if r not in ROLE_CHOICES:
            raise Invalid("Choose a valid role.")
        justification = (justification or "").strip()
        if not 5 <= len(justification) <= 500:
            raise Invalid("A justification of 5-500 characters is required.")
        if email == actor.email:
            raise Conflict("You cannot change your own access.")
        expires_at = time.time() + expires_days * 86400 if expires_days else None
        prev = self.db.one("SELECT role, status FROM app_access WHERE email=?", (email,))
        if prev and prev["role"] == Role.ADMIN.value and r != Role.ADMIN:
            self._ensure_other_admin(email)
        self.db.run(
            "INSERT INTO app_access(email, role, status, granted_by, granted_at, expires_at, justification,"
            " ticket) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(email) DO UPDATE SET role=excluded.role,"
            " status='active', granted_by=excluded.granted_by, granted_at=excluded.granted_at,"
            " expires_at=excluded.expires_at, justification=excluded.justification, ticket=excluded.ticket",
            (email, r.value, "active", actor.email, time.time(), expires_at, justification, ticket or None))
        self._history(email, "grant" if not prev else "update", r.value, actor.email, justification, ticket)
        self.end_sessions(email)
        self.svc.audit("access.grant", "success", actor, details={
            "target": mask_email(email), "role": r.value,
            "previous_role": prev["role"] if prev else None})

    def set_status(self, actor: Actor, email: str, action: str, justification: str = "") -> None:
        self.svc.require(actor, Permission.REVOKE_USER_ACCESS, stepup=True)
        statuses = {"disable": "disabled", "enable": "active", "revoke": "revoked"}
        if action not in statuses:
            raise Invalid("Unknown action.")
        email = canonical_email(email)
        if email == actor.email:
            raise Conflict("You cannot change your own access.")
        row = self.db.one("SELECT * FROM app_access WHERE email=?", (email,))
        if row is None:
            raise Invalid("No such grant.")
        if action != "enable" and row["role"] == Role.ADMIN.value:
            self._ensure_other_admin(email)
        self.db.run("UPDATE app_access SET status=? WHERE email=?", (statuses[action], email))
        self._history(email, action, row["role"], actor.email, justification or None, None)
        if action != "enable":
            self.end_sessions(email)
        self.svc.audit("access." + action, "success", actor,
                       details={"target": mask_email(email), "role": row["role"]})

    def _ensure_other_admin(self, email: str) -> None:
        r = self.db.one("SELECT COUNT(*) AS n FROM app_access WHERE role=? AND status='active' AND email<>?",
                        (Role.ADMIN.value, email))
        if not r or r["n"] < 1:
            raise Conflict("At least one active administrator must remain.")

    def end_sessions(self, email: str) -> None:
        self.db.run("DELETE FROM sessions WHERE upn=?", (email,))

    def _history(self, email, action, role, actor, justification, ticket) -> None:
        self.db.run("INSERT INTO access_history(ts, email, action, role, actor, justification, ticket)"
                    " VALUES (?,?,?,?,?,?,?)", (time.time(), email, action, role, actor, justification, ticket))
