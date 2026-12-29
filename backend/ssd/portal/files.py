"""File sharing: upload -> quarantine -> scan -> encrypt at rest -> named recipients only."""
from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from ..auth.rbac import Permission
from ..crypto import CryptoError, new_token
from .crypto_store import Vault
from .display import mask_email
from .inspection import MESSAGES, InspectionService, detect_type
from .pgp import PgpError, PgpService
from .scanner import CLEAN, INFECTED, REALTIME, Scan, Scanner, blocked_by_antivirus
from .service import Actor, Conflict, Gone, Invalid, NotFound, PortalService

log = logging.getLogger(__name__)
_BAD = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def sanitize_filename(name: str) -> str:
    name = unicodedata.normalize("NFKC", name or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = _BAD.sub("_", name).strip(" .")
    if not name or name.split(".")[0].upper() in _RESERVED:
        name = "file_" + name
    if len(name) > 150:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:140] + dot + ext[:9]) if dot else name[:150]
    return name or "file"


def safe_join(base: Path, name: str) -> Path:
    base = base.resolve()
    p = (base / name).resolve()
    if p.parent != base:
        raise Invalid("Invalid path.")
    return p


def _remove(p: Path) -> None:
    try:
        p.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        log.warning("could not delete a quarantined file; it will be retried at the next start")


@dataclass
class UploadResult:
    name: str
    file_id: str | None
    verdict: str
    message: str

    @property
    def ok(self) -> bool:
        return self.file_id is not None


@dataclass
class Download:
    filename: str
    size: int
    chunks: Iterator[bytes]


class FilesService:
    def __init__(self, svc: PortalService, vault: Vault, scanner: Scanner, pgp: PgpService,
                 inspection: InspectionService) -> None:
        self.svc, self.db, self.cfg = svc, svc.db, svc.cfg
        self.vault, self.scanner, self.pgp = vault, scanner, pgp
        self.inspection = inspection
        self.quarantine = Path(self.cfg.data_dir) / "quarantine"
        self.storage = Path(self.cfg.data_dir) / "storage"
        for d in (self.quarantine, self.storage):
            d.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
        for left in self.quarantine.glob("*.q"):  # unencrypted leftovers from a crash
            _remove(left)

    def upload(self, actor: Actor, files: list[tuple[str, BinaryIO]], recipients: str,
               expires_hours: int) -> list[UploadResult]:
        self.svc.require(actor, Permission.SHARE_FILES)
        emails = self.svc.normalise_recipients(recipients, actor)
        if expires_hours not in self.cfg.file_expiry_hours:
            raise Invalid("Choose an expiry from the list.")
        files = [(n, f) for n, f in files if n]
        if not files:
            raise Invalid("Choose at least one file.")
        if len(files) > self.cfg.max_files_per_share:
            raise Invalid(f"No more than {self.cfg.max_files_per_share} files at a time.")
        if self.cfg.pgp_mode == "required" and any(self.pgp.public(e) is None for e in emails):
            self.svc.audit("file.upload", "denied", actor, details={"reason": "recipient_key_missing"})
            raise Invalid("Every recipient needs an active sealing key before you can share "
                          "with them (Settings > Keys).")
        results: list[UploadResult] = []
        for raw_name, stream in files:
            name = sanitize_filename(raw_name)
            try:
                results.append(self._one(actor, name, stream, emails, expires_hours))
            except (Invalid, Conflict) as e:  # one bad file doesn't stop the others
                results.append(UploadResult(name, None, "", e.public))
        shared = [r for r in results if r.ok]
        if shared:
            for e in emails:
                self.svc.notify(e, "file.shared", shared[0].file_id,
                                f"{actor.name} shared {len(shared)} file{'s' if len(shared) != 1 else ''} with you.")
        return results

    def _receive(self, stream: BinaryIO, q: Path) -> tuple[int, str, bytes]:
        """Stream the upload into quarantine. Returns size, SHA-256 and the first bytes."""
        size, digest, head = 0, hashlib.sha256(), b""
        with open(q, "xb") as out:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > self.cfg.max_file_bytes:
                    raise Invalid("This file is larger than the allowed limit.")
                head = head or chunk[:4096]
                digest.update(chunk)
                out.write(chunk)
        return size, digest.hexdigest(), head

    def _one(self, actor: Actor, filename: str, stream: BinaryIO, emails: list[str], hours: int) -> UploadResult:
        fid = new_token()
        q = safe_join(self.quarantine, new_token() + ".q")
        ext = filename.rsplit(".", 1)[-1][:10] if "." in filename else ""
        try:
            try:
                size, digest, head = self._receive(stream, q)
            except OSError as exc:
                if not blocked_by_antivirus(exc):
                    raise
                self.inspection.record(actor, "file", Scan(INFECTED, REALTIME), ref=fid, name=filename, ext=ext,
                                       detected="Not read")
                return UploadResult(filename, None, INFECTED, f"{filename} was {MESSAGES[INFECTED]}.")
            if size == 0:
                raise Invalid("Empty files cannot be shared.")
            if shutil.disk_usage(self.storage).free < size * 2 + 100 * 1024 * 1024:
                raise Conflict("Not enough storage space. Try again later.")
            detected = detect_type(head, ext)
            res = self.inspection.file(actor, q, ref=fid, name=filename, ext=ext, size=size, sha256=digest,
                                       detected=detected)
            if res.verdict != CLEAN:
                why = f" ({res.threat or res.detail})" if res.threat or res.detail else ""
                return UploadResult(filename, None, res.verdict, f"{filename} was {MESSAGES[res.verdict]}{why}.")
            storage_name = new_token() + ".bin"
            dest = safe_join(self.storage, storage_name)
            try:
                with open(q, "rb") as src, open(dest, "xb") as dst:
                    wrapped, total, stored_digest = self.vault.encrypt_file(fid, src, dst)
            except OSError as exc:
                _remove(dest)
                if not blocked_by_antivirus(exc) and q.exists():
                    raise
                self.inspection.record(actor, "file", Scan(INFECTED, REALTIME), ref=fid, name=filename, ext=ext,
                                       size=size, sha256=digest, detected=detected)
                return UploadResult(filename, None, INFECTED, f"{filename} was {MESSAGES[INFECTED]}.")
            if stored_digest != digest:  # what is stored must be exactly what was scanned
                dest.unlink(missing_ok=True)
                raise Conflict("The file changed while it was being checked. Try again.")
            try:
                packages, missing = self.pgp.seal_for(fid, actor.email, emails, self.vault.kek.unwrap(wrapped, fid),
                                                      mode=self.cfg.pgp_mode, use="file")
                if missing and self.cfg.pgp_mode == "required":
                    raise Invalid("A recipient's sealing key is no longer available. Try again.")
            except Exception:
                dest.unlink(missing_ok=True)
                raise
            if missing and self.cfg.pgp_mode == "prefer":
                for e in missing:
                    self.svc.audit("file.pgp_fallback", "success", actor, ref=fid, details={"target": mask_email(e)})
            if not missing:
                wrapped = None  # only the sealed copies of the file key remain
            now = time.time()
            with self.db.tx() as con:
                con.execute("INSERT INTO files(id, owner_oid, owner_email, filename, size, sha256, wrapped_dek,"
                            " storage_name, created_at, expires_at, status, scan_verdict, sealed, detected) VALUES"
                            " (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                            (fid, actor.oid, actor.email, filename, total, digest, wrapped, storage_name, now,
                             now + hours * 3600, "active", res.verdict, int(bool(packages)), detected))
                for e in emails:
                    con.execute("INSERT INTO file_recipients(file_id, email) VALUES (?,?)", (fid, e))
                    if e in packages:
                        con.execute("INSERT INTO file_packages(file_id, email, package) VALUES (?,?,?)",
                                    (fid, e, packages[e]))
            self.svc.audit("file.upload", "success", actor, ref=fid, details={
                "size": total, "recipient_count": len(emails), "verdict": res.verdict, "filename_ext": ext,
                "sealed": bool(packages)})
            return UploadResult(filename, fid, res.verdict, f"{filename} is clean and was shared.")
        finally:
            _remove(q)

    def download(self, actor: Actor, fid: str) -> Download:
        self.svc.require(actor, Permission.RECEIVE_FILES)
        f = self.db.one("SELECT * FROM files WHERE id=?", (fid,))
        rec = self.db.one("SELECT 1 FROM file_recipients WHERE file_id=? AND email=?", (fid, actor.email))
        if f is None or rec is None:
            raise NotFound()
        if f["status"] != "active" or f["expires_at"] < time.time() or not f["storage_name"]:
            raise Gone()
        path = safe_join(self.storage, f["storage_name"])
        pkg = self.db.one("SELECT package FROM file_packages WHERE file_id=? AND email=?", (fid, actor.email))
        try:
            dek = (self.pgp.open(fid, f["owner_email"], actor.email, pkg["package"], use="file")
                   if pkg else None)
            self.vault.verify_file(fid, f["wrapped_dek"], path, dek=dek)  # full integrity pass before streaming
        except (CryptoError, PgpError, OSError):
            self.svc.audit("file.download", "denied", actor, ref=fid, details={"reason": "integrity"})
            raise Gone() from None
        self.db.run("UPDATE file_recipients SET downloads=downloads+1 WHERE file_id=? AND email=?",
                    (fid, actor.email))
        self.svc.notify(f["owner_email"], "file.downloaded", fid, f"{actor.name} downloaded {f['filename']}.")
        self.svc.audit("file.download", "success", actor, ref=fid, details={"size": f["size"]})
        return Download(f["filename"], f["size"],
                        iter(self.vault.decrypting_reader(fid, f["wrapped_dek"], path, dek=dek)))

    def revoke(self, actor: Actor, fid: str) -> None:
        self.svc.require(actor, Permission.REVOKE_OWN)
        f = self.db.one("SELECT * FROM files WHERE id=?", (fid,))
        if f is None or f["owner_oid"] != actor.oid:
            raise NotFound()
        if f["status"] != "active":
            raise Conflict("This file is no longer active.")
        self._delete(f, "revoked")
        self.svc.audit("file.revoke", "success", actor, ref=fid)

    def list_sent(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.SHARE_FILES)
        rows = self.db.all("SELECT id, filename, size, created_at, expires_at, status, sealed, detected FROM files"
                           " WHERE owner_oid=? ORDER BY created_at DESC", (actor.oid,))
        for r in rows:
            r["recipients"] = self.db.all("SELECT email, downloads FROM file_recipients WHERE file_id=?", (r["id"],))
        return rows

    def list_received(self, actor: Actor) -> list[dict]:
        self.svc.require(actor, Permission.RECEIVE_FILES)
        return self.db.all("SELECT f.id, f.filename, f.size, f.owner_email, f.created_at, f.expires_at, f.status, f.sealed,"
                           " f.detected,"
                           " r.downloads FROM files f JOIN file_recipients r ON r.file_id=f.id WHERE r.email=?"
                           " ORDER BY f.created_at DESC", (actor.email,))

    def expire_tick(self) -> int:
        rows = self.db.all("SELECT * FROM files WHERE status='active' AND expires_at<?", (time.time(),))
        for f in rows:
            self._delete(f, "expired")
            self.svc.audit("file.expire", "success", ref=f["id"])
        return len(rows)

    def _delete(self, f: dict, status: str) -> None:
        if f["storage_name"]:
            try:
                safe_join(self.storage, f["storage_name"]).unlink()
            except FileNotFoundError:
                pass
        self.db.run("UPDATE files SET status=?, wrapped_dek=NULL, storage_name=NULL WHERE id=?", (status, f["id"]))
        self.db.run("DELETE FROM file_packages WHERE file_id=?", (f["id"],))
