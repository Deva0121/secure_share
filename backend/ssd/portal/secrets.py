"""Approval-gated, one-time secret workflow.

create -> notify -> recipient request (justification) -> owner approve/reject
-> optional access key / step-up -> retrieve (single SQL transaction consumes the authorization)
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass

from ..auth.rbac import Permission
from ..crypto import (CryptoError, access_key_fingerprint, generate_access_key, hash_pin, new_token,
                      verify_pin)
from .crypto_store import Vault
from .display import mask_email
from .inspection import MESSAGES, InspectionService
from .pgp import PgpError, PgpService
from .scanner import CLEAN
from .service import (Actor, Conflict, Forbidden, Gone, Invalid, Locked, NotFound, PortalService,
                      StepUpRequired)

log = logging.getLogger(__name__)

SECRET_TYPES = {"password": "Password", "api_key": "API key", "text": "Text", "connection": "Connection string",
                "certificate": "Certificate / key"}
OPEN_REQUEST = ("pending", "approved")
PASSWORD_MAX = 256


@dataclass
class Revealed:
    secret_id: str
    request_id: str
    name: str
    type: str
    value: str
    view_seconds: int
    view_ends_at: float
    allow_copy: bool


@dataclass
class Created:
    secret_id: str
    access_key: str | None


class SecretsService:
    def __init__(self, svc: PortalService, vault: Vault, pgp: PgpService, pepper: bytes,
                 inspection: InspectionService) -> None:
        self.svc, self.db, self.cfg = svc, svc.db, svc.cfg
        self.vault, self.pgp = vault, pgp
        self._pepper = pepper
        self.inspection = inspection

    # ---- owner side ------------------------------------------------------------------------
    def create(self, actor: Actor, *, name: str, type: str, value: str, recipients: str,
               expires_minutes: int, view_seconds: int, one_time: bool, require_approval: bool,
               pin: str = "", generate: bool = False, require_fresh_auth: bool = False,
               allow_copy: bool = False) -> Created:
        self.svc.require(actor, Permission.CREATE_SECRET)
        name = (name or "").strip()
        if not 1 <= len(name) <= 120:
            raise Invalid("Give the secret a name (up to 120 characters).")
        if type not in SECRET_TYPES:
            raise Invalid("Choose a secret type.")
        raw = (value or "").encode("utf-8")
        if not raw:
            raise Invalid("The secret value is empty.")
        if len(raw) > self.cfg.max_secret_bytes:
            raise Invalid("The secret value is too large.")
        # Passwords skip inspection, so they must look like one: this stops a script being labelled "password".
        if type == "password" and (len(value) > PASSWORD_MAX or "\n" in value.strip("\r\n")):
            raise Invalid(f"A password is one line of up to {PASSWORD_MAX} characters. Choose another type for this.")
        emails = self.svc.normalise_recipients(recipients, actor)
        if expires_minutes not in self.cfg.expiry_options:
            raise Invalid("Choose an expiry from the list.")
        if view_seconds not in self.cfg.view_durations:
            raise Invalid("Choose a view duration from the list.")
        if (pin or "").strip():  # a page left open from before keys were generated; never share it unprotected
            raise Invalid("You can't choose your own PIN any more. Reload this page to use a generated access key.")

        sid = new_token()
        if type == "password":
            self.inspection.exempt(actor, ref=sid, name=name)
        else:
            res = self.inspection.text(actor, raw, ref=sid, name=name, label=SECRET_TYPES[type])
            if res.verdict != CLEAN:
                raise Invalid(f"“{name}” was {MESSAGES[res.verdict]}.")
        packages, missing = self.pgp.seal_for(sid, actor.email, emails, raw, mode=self.cfg.pgp_mode, use="secret")
        if missing and self.cfg.pgp_mode == "required":
            self.svc.audit("secret.create", "denied", actor, details={"reason": "recipient_key_missing"})
            raise Invalid("Every recipient needs an active sealing key before you can share "
                          "with them (Settings > Keys).")
        if missing and self.cfg.pgp_mode == "prefer":
            for e in missing:
                self.svc.audit("secret.pgp_fallback", "success", actor, ref=sid, details={"target": mask_email(e)})
        access_key = self._issue_key() if generate else None
        pin_hash = hash_pin(access_key, self._pepper) if access_key else None
        wrapped = ct = None
        if len(packages) < len(emails):
            wrapped, ct = self.vault.encrypt_value(sid, raw)
        now = time.time()
        with self.db.tx() as con:
            con.execute(
                "INSERT INTO secrets(id, owner_oid, owner_email, name, type, wrapped_dek, ciphertext,"
                " created_at, expires_at, view_seconds, one_time, require_approval, pin_hash,"
                " require_fresh_auth, allow_copy, status, sealed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (sid, actor.oid, actor.email, name, type, wrapped, ct, now, now + expires_minutes * 60,
                 view_seconds, int(one_time), int(require_approval), pin_hash, int(require_fresh_auth),
                 int(allow_copy), "active", int(bool(packages))))
            for e in emails:
                con.execute("INSERT INTO secret_recipients(secret_id, email, status) VALUES (?,?,?)",
                            (sid, e, "notified"))
                if e in packages:
                    con.execute("INSERT INTO secret_packages(secret_id, email, package) VALUES (?,?,?)",
                                (sid, e, packages[e]))
        for e in emails:
            self.svc.notify(e, "secret.shared", sid, f"{actor.name} shared “{name}” with you.")
        self.svc.audit("secret.create", "success", actor, ref=sid, details={
            "recipient_count": len(emails), "expires_minutes": expires_minutes,
            "view_seconds": view_seconds, "one_time": one_time, "require_approval": require_approval,
            "sealed": bool(packages), "kind": type})
        return Created(sid, access_key)

    def _issue_key(self) -> str:
        """A new access key, checked against every key issued before so that none is ever used twice."""
        while True:
            key = generate_access_key()
            if self.db.run("INSERT OR IGNORE INTO issued_keys(fingerprint, created_at) VALUES (?,?)",
                           (access_key_fingerprint(key, self._pepper), time.time())):
                return key

    def list_sent(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.VIEW_OWN)
        rows = self.db.all("SELECT id, name, type, created_at, expires_at, status, one_time, require_approval,"
                           " pin_hash IS NOT NULL AS has_pin FROM secrets WHERE owner_oid=?"
                           " ORDER BY created_at DESC", (actor.oid,))
        for r in rows:
            r["recipients"] = self.db.all("SELECT email, status, views FROM secret_recipients WHERE secret_id=?",
                                          (r["id"],))
            r["pending"] = sum(1 for x in self.db.all(
                "SELECT 1 FROM access_requests WHERE secret_id=? AND status='pending'", (r["id"],)))
        return rows

    def list_received(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        return self.db.all(
            "SELECT s.id, s.name, s.type, s.owner_email, s.created_at, s.expires_at, s.status, s.one_time,"
            " s.require_approval, r.status AS my_status FROM secrets s JOIN secret_recipients r"
            " ON r.secret_id = s.id WHERE r.email=? ORDER BY s.created_at DESC", (actor.email,))

    def detail(self, actor: Actor, sid: str) -> dict:
        """Owner or addressed recipient only. Everyone else gets NotFound (no IDOR oracle)."""
        self.svc.require(actor, Permission.VIEW_OWN)
        s = self._secret(sid)
        is_owner = s["owner_oid"] == actor.oid
        rec = self.db.one("SELECT * FROM secret_recipients WHERE secret_id=? AND email=?", (sid, actor.email))
        if not is_owner and rec is None:
            raise NotFound()
        out = {k: s[k] for k in ("id", "name", "type", "owner_email", "created_at", "expires_at", "status",
                                 "view_seconds", "one_time", "require_approval", "require_fresh_auth",
                                 "allow_copy", "sealed")}
        out["has_pin"] = s["pin_hash"] is not None
        out["is_owner"] = is_owner
        if is_owner:
            out["recipients"] = self.db.all("SELECT email, status, views FROM secret_recipients WHERE secret_id=?",
                                            (sid,))
            out["requests"] = self.db.all("SELECT id, recipient_email, justification, status, created_at,"
                                          " decided_at, grant_expires_at FROM access_requests WHERE secret_id=?"
                                          " ORDER BY created_at DESC", (sid,))
        else:
            out["my_request"] = self._my_request(sid, actor.email)
        return out

    def approve(self, actor: Actor, sid: str, request_id: str) -> None:
        self._decide(actor, sid, request_id, approve=True)

    def reject(self, actor: Actor, sid: str, request_id: str) -> None:
        self._decide(actor, sid, request_id, approve=False)

    def _decide(self, actor: Actor, sid: str, request_id: str, *, approve: bool) -> None:
        self.svc.require(actor, Permission.APPROVE_REQUEST)
        now = time.time()
        with self.db.tx() as con:
            s = con.execute("SELECT * FROM secrets WHERE id=?", (sid,)).fetchone()
            if s is None or s["owner_oid"] != actor.oid:  # owner only; no admin bypass
                raise NotFound()
            if s["status"] != "active" or s["expires_at"] < now:
                raise Gone()
            rq = con.execute("SELECT * FROM access_requests WHERE id=? AND secret_id=?", (request_id, sid)).fetchone()
            if rq is None:
                raise NotFound()
            if rq["status"] != "pending":
                raise Conflict("This request has already been decided.")
            status = "approved" if approve else "rejected"
            grant_exp = min(now + self.cfg.grant_minutes * 60, s["expires_at"]) if approve else None
            con.execute("UPDATE access_requests SET status=?, decided_at=?, decided_by=?, grant_expires_at=?"
                        " WHERE id=? AND status='pending'", (status, now, actor.email, grant_exp, request_id))
            con.execute("UPDATE secret_recipients SET status=? WHERE secret_id=? AND email=?",
                        (status, sid, rq["recipient_email"]))
            recipient = rq["recipient_email"]
            name = s["name"]
        self.svc.notify(recipient, f"request.{status}", sid,
                        f"Your request for “{name}” was {status}." + (
                            f" You have {self.cfg.grant_minutes} minutes to view it." if approve else ""))
        self.svc.audit(f"request.{'approve' if approve else 'reject'}", "success", actor, ref=sid,
                       details={"request_id": request_id, "target": mask_email(recipient)})

    def revoke(self, actor: Actor, sid: str) -> None:
        self.svc.require(actor, Permission.REVOKE_OWN)
        with self.db.tx() as con:
            s = con.execute("SELECT owner_oid, status FROM secrets WHERE id=?", (sid,)).fetchone()
            if s is None or s["owner_oid"] != actor.oid:
                raise NotFound()
            if s["status"] != "active":
                raise Conflict("This secret is no longer active.")
            self._destroy(con, sid, "revoked")
        self.svc.audit("secret.revoke", "success", actor, ref=sid)

    # ---- recipient side --------------------------------------------------------------------
    def request(self, actor: Actor, sid: str, justification: str) -> str:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        justification = (justification or "").strip()
        now = time.time()
        with self.db.tx() as con:
            s = con.execute("SELECT * FROM secrets WHERE id=?", (sid,)).fetchone()
            rec = con.execute("SELECT 1 FROM secret_recipients WHERE secret_id=? AND email=?",
                              (sid, actor.email)).fetchone()
            if s is None or rec is None:
                raise NotFound()
            if s["status"] != "active" or s["expires_at"] < now:
                raise Gone()
            if s["require_approval"] and not 5 <= len(justification) <= 500:
                raise Invalid("Explain why you need this secret (5-500 characters).")
            if len(justification) > 500:
                raise Invalid("Justification is too long.")
            existing = con.execute(
                "SELECT status, grant_expires_at FROM access_requests WHERE secret_id=? AND recipient_email=?"
                " AND status IN ('pending','approved','locked','consumed')", (sid, actor.email)).fetchall()
            for e in existing:
                if e["status"] == "pending" or e["status"] == "locked":
                    raise Conflict("You already have an open request for this secret.")
                if e["status"] == "approved" and (e["grant_expires_at"] or 0) > now:
                    raise Conflict("You already have an open request for this secret.")
                if e["status"] == "consumed" and s["one_time"]:
                    raise Gone("You have already viewed this one-time secret.")
            rid = new_token()
            auto = not s["require_approval"]
            con.execute(
                "INSERT INTO access_requests(id, secret_id, recipient_email, justification, status, created_at,"
                " decided_at, decided_by, grant_expires_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (rid, sid, actor.email, justification, "approved" if auto else "pending", now,
                 now if auto else None, "auto" if auto else None,
                 min(now + self.cfg.grant_minutes * 60, s["expires_at"]) if auto else None))
            con.execute("UPDATE secret_recipients SET status=? WHERE secret_id=? AND email=?",
                        ("approved" if auto else "requested", sid, actor.email))
            owner, name = s["owner_email"], s["name"]
        if not auto:
            self.svc.notify(owner, "request.new", sid, f"{actor.name} requested access to “{name}”.")
        self.svc.audit("request.create", "success", actor, ref=sid,
                       details={"request_id": rid, "status": "approved" if auto else "pending"})
        return rid

    def unlock(self, actor: Actor, sid: str, pin: str) -> None:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        now = time.time()
        with self.db.tx() as con:
            s = con.execute("SELECT * FROM secrets WHERE id=?", (sid,)).fetchone()
            rq = self._approved_request(con, sid, actor.email) if s else None
            if s is None or rq is None:
                raise NotFound()
            if not s["pin_hash"]:
                return
            if rq["status"] == "locked":
                raise Locked("Too many incorrect access keys. Ask the owner to share again.", 0)
            if rq["pin_locked_until"] > now:
                raise Locked("Wait before trying again.", int(rq["pin_locked_until"] - now) + 1)
            ok = verify_pin(s["pin_hash"], "".join((pin or "").split()), self._pepper)
            if ok:
                con.execute("UPDATE access_requests SET unlocked=1, pin_failures=0, pin_locked_until=0"
                            " WHERE id=?", (rq["id"],))
            else:
                fails = rq["pin_failures"] + 1
                delay = min(300, 2 ** (fails - 1))
                hard = fails >= self.cfg.pin_max_attempts
                con.execute("UPDATE access_requests SET pin_failures=?, pin_locked_until=?, status=? WHERE id=?",
                            (fails, now + delay, "locked" if hard else rq["status"], rq["id"]))
        if ok:
            self.svc.audit("secret.unlock", "success", actor, ref=sid, details={"request_id": rq["id"]})
            return
        self.svc.audit("secret.unlock", "denied", actor, ref=sid,
                       details={"request_id": rq["id"], "attempts": fails, "retry_after": delay})
        if hard:
            self.svc.notify(s["owner_email"], "request.locked", sid,
                            f"A recipient was locked out of “{s['name']}” after repeated wrong access keys.")
            raise Locked("Too many incorrect access keys. Ask the owner to share again.", 0)
        raise Locked("That access key is not correct.", delay)

    def retrieve(self, actor: Actor, sid: str) -> Revealed:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        now = time.time()
        with self.db.tx() as con:
            s = con.execute("SELECT * FROM secrets WHERE id=?", (sid,)).fetchone()
            rec = con.execute("SELECT 1 FROM secret_recipients WHERE secret_id=? AND email=?",
                              (sid, actor.email)).fetchone() if s else None
            if s is None or rec is None:
                raise NotFound()
            if s["status"] != "active" or s["expires_at"] < now:
                raise Gone()
            rq = self._approved_request(con, sid, actor.email)
            if rq is None or rq["status"] != "approved" or (rq["grant_expires_at"] or 0) < now:
                raise Forbidden("You need an approved request to view this secret.")
            if s["pin_hash"] and not rq["unlocked"]:
                raise Forbidden("Enter the access key first.")
            if s["require_fresh_auth"] and not self.svc.is_fresh(actor):
                raise StepUpRequired()
            pkg = con.execute("SELECT package FROM secret_packages WHERE secret_id=? AND email=?",
                              (sid, actor.email)).fetchone()
            try:
                if pkg is not None:
                    pt = self.pgp.open(sid, s["owner_email"], actor.email, pkg["package"])
                elif s["wrapped_dek"] is not None:
                    pt = self.vault.decrypt_value(sid, s["wrapped_dek"], s["ciphertext"])
                else:
                    raise CryptoError("no ciphertext")
            except (CryptoError, PgpError):
                log.warning("secret integrity check failed")
                self.svc.audit("secret.retrieve", "denied", actor, ref=sid, details={"reason": "integrity"})
                raise Gone() from None
            ends = now + s["view_seconds"]
            if s["one_time"]:
                n = con.execute("UPDATE access_requests SET status='consumed', view_ends_at=? WHERE id=?"
                                " AND status='approved'", (ends, rq["id"])).rowcount
                if n != 1:
                    raise Gone()
                con.execute("UPDATE secret_recipients SET status='viewed', views=views+1 WHERE secret_id=?"
                            " AND email=?", (sid, actor.email))
                left = con.execute("SELECT COUNT(*) FROM secret_recipients WHERE secret_id=? AND status<>'viewed'",
                                   (sid,)).fetchone()[0]
                if left == 0:
                    self._destroy(con, sid, "consumed")
            else:
                con.execute("UPDATE access_requests SET view_ends_at=? WHERE id=?", (ends, rq["id"]))
                con.execute("UPDATE secret_recipients SET status='viewed', views=views+1 WHERE secret_id=?"
                            " AND email=?", (sid, actor.email))
            result = Revealed(sid, rq["id"], s["name"], s["type"], pt.decode("utf-8", "replace"),
                              s["view_seconds"], ends, bool(s["allow_copy"]))
            owner = s["owner_email"]
        self.svc.notify(owner, "secret.viewed", sid, f"{actor.name} viewed “{result.name}”.")
        self.svc.audit("secret.retrieve", "success", actor, ref=sid,
                       details={"request_id": rq["id"], "one_time": bool(s["one_time"])})
        return result

    def lock(self, actor: Actor, sid: str) -> None:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        rq = self._latest_viewed(sid, actor.email)
        if rq is None:
            raise NotFound()
        self.db.run("UPDATE access_requests SET view_ends_at=MIN(COALESCE(view_ends_at, ?), ?) WHERE id=?",
                    (time.time(), time.time(), rq["id"]))
        self.svc.audit("secret.view_closed", "success", actor, ref=sid, details={"request_id": rq["id"]})

    def copied(self, actor: Actor, sid: str) -> None:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        s = self.db.one("SELECT allow_copy FROM secrets WHERE id=?", (sid,))
        rq = self._latest_viewed(sid, actor.email)
        if s is None or rq is None:
            raise NotFound()
        if not s["allow_copy"]:
            self.svc.audit("secret.copied", "denied", actor, ref=sid, details={"reason": "copy_not_allowed"})
            raise Forbidden("Copying is not allowed for this secret.")
        if time.time() > (rq["view_ends_at"] or 0):
            self.svc.audit("secret.copied", "denied", actor, ref=sid, details={"reason": "window_closed"})
            raise Gone("The viewing window has closed.")
        self.svc.audit("secret.copied", "success", actor, ref=sid, details={"request_id": rq["id"]})

    def approvals(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.APPROVE_REQUEST)
        return self.db.all(
            "SELECT r.id, r.secret_id, r.recipient_email, r.justification, r.created_at, s.name FROM"
            " access_requests r JOIN secrets s ON s.id=r.secret_id WHERE s.owner_oid=? AND r.status='pending'"
            " AND s.status='active' ORDER BY r.created_at", (actor.oid,))

    def my_requests(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.REQUEST_SECRET)
        return self.db.all(
            "SELECT r.id, r.secret_id, r.status, r.created_at, r.grant_expires_at, s.name, s.owner_email,"
            " s.status AS secret_status FROM access_requests r JOIN secrets s ON s.id=r.secret_id"
            " WHERE r.recipient_email=? ORDER BY r.created_at DESC", (actor.email,))

    def counts(self, actor: Actor) -> dict:
        now = time.time()
        return {
            "sent_active": self.db.one("SELECT COUNT(*) n FROM secrets WHERE owner_oid=? AND status='active'"
                                       " AND expires_at>?", (actor.oid, now))["n"],
            "received": self.db.one("SELECT COUNT(*) n FROM secret_recipients r JOIN secrets s ON s.id=r.secret_id"
                                    " WHERE r.email=? AND s.status='active' AND s.expires_at>?",
                                    (actor.email, now))["n"],
            "approvals": self.db.one("SELECT COUNT(*) n FROM access_requests r JOIN secrets s ON s.id=r.secret_id"
                                     " WHERE s.owner_oid=? AND r.status='pending' AND s.status='active'",
                                     (actor.oid,))["n"],
        }

    # ---- maintenance -----------------------------------------------------------------------
    def expire_tick(self) -> int:
        now = time.time()
        ids = [r["id"] for r in self.db.all("SELECT id FROM secrets WHERE status='active' AND expires_at<?", (now,))]
        for sid in ids:
            with self.db.tx() as con:
                self._destroy(con, sid, "expired")
            self.svc.audit("secret.expire", "success", ref=sid)
        self.db.run("UPDATE access_requests SET status='expired' WHERE status='approved' AND grant_expires_at<?",
                    (now,))
        return len(ids)

    # ---- helpers ---------------------------------------------------------------------------
    def _secret(self, sid: str) -> dict:
        s = self.db.one("SELECT * FROM secrets WHERE id=?", (sid,))
        if s is None:
            raise NotFound()
        return s

    def _my_request(self, sid: str, email: str) -> dict | None:
        return self.db.one("SELECT id, status, justification, created_at, grant_expires_at, unlocked,"
                           " pin_failures, pin_locked_until, view_ends_at FROM access_requests WHERE secret_id=?"
                           " AND recipient_email=? ORDER BY created_at DESC LIMIT 1", (sid, email))

    @staticmethod
    def _approved_request(con, sid: str, email: str):
        return con.execute("SELECT * FROM access_requests WHERE secret_id=? AND recipient_email=? AND status IN"
                           " ('approved','locked') ORDER BY created_at DESC LIMIT 1", (sid, email)).fetchone()

    def _latest_viewed(self, sid: str, email: str) -> dict | None:
        return self.db.one("SELECT * FROM access_requests WHERE secret_id=? AND recipient_email=? AND"
                           " view_ends_at IS NOT NULL ORDER BY created_at DESC LIMIT 1", (sid, email))

    @staticmethod
    def _destroy(con, sid: str, status: str) -> None:
        con.execute("UPDATE secrets SET status=?, wrapped_dek=NULL, ciphertext=NULL WHERE id=?", (status, sid))
        con.execute("DELETE FROM secret_packages WHERE secret_id=?", (sid,))
        con.execute("UPDATE access_requests SET status='cancelled' WHERE secret_id=? AND status IN"
                    " ('pending','approved','locked')", (sid,))
