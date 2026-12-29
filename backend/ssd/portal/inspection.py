"""Inspect everything that is shared, and keep the result for auditors.

Files of every type and all text secrets are inspected. Passwords are exempt: they are recorded as such, and
nothing about their content is looked at. Results never contain content; a file's SHA-256 is kept so it can be
looked up, but no hash is kept for text because short secrets could be guessed from it.
"""
from __future__ import annotations

import time
from pathlib import Path

from ..auth.rbac import Permission
from ..crypto import new_token
from .scanner import CLEAN, INFECTED, REALTIME, UNKNOWN, Scan, Scanner, antivirus_took
from .service import Actor, PortalService

EXEMPT = "exempt"
VERDICTS = (INFECTED, UNKNOWN, CLEAN, EXEMPT)
MESSAGES = {INFECTED: "blocked, because the antivirus found malware",
            UNKNOWN: "not shared, because the antivirus could not inspect it"}

PROGRAM = "Program"
_MAGIC = [(b"MZ", PROGRAM), (b"\x7fELF", PROGRAM), (b"\xcf\xfa\xed\xfe", PROGRAM), (b"\xca\xfe\xba\xbe", PROGRAM),
          (b"#!", "Script"), (b"%PDF", "PDF"), (b"PK\x03\x04", "Zip or Office file"), (b"Rar!", "RAR archive"),
          (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"), (b"\x1f\x8b", "Gzip archive"),
          (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Legacy Office or MSI file"), (b"\x89PNG", "Image"),
          (b"\xff\xd8\xff", "Image"), (b"GIF8", "Image"), (b"L\x00\x00\x00\x01\x14\x02\x00", "Windows shortcut")]
SCRIPT_EXT = {"bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "sh", "py", "scr", "reg", "lnk"}
_PLAIN = {"pdf", "png", "jpg", "jpeg", "gif", "txt", "csv", "doc", "docx", "xls", "xlsx", "ppt", "pptx"}


def detect_type(head: bytes, ext: str) -> str:
    """What the content really is, whatever the file name says."""
    for magic, label in _MAGIC:
        if head.startswith(magic):
            if label in (PROGRAM, "Script") and ext.lower() in _PLAIN:
                return f"{label} disguised as .{ext.lower()}"
            return label
    if ext.lower() in SCRIPT_EXT:
        return "Script"
    if head and b"\x00" not in head:
        return "Text"
    return "Other data"


def runs_code(detected: str) -> bool:
    return detected.startswith((PROGRAM, "Script", "Windows shortcut"))


class InspectionService:
    def __init__(self, svc: PortalService, scanner: Scanner) -> None:
        self.svc, self.db, self.scanner = svc, svc.db, scanner

    def file(self, actor: Actor, path: Path, *, ref: str, name: str, ext: str, size: int, sha256: str,
             detected: str) -> Scan:
        t0 = time.monotonic()
        res = self.scanner.scan_file(path)
        self.record(actor, "file", res, ref=ref, name=name, ext=ext, size=size, sha256=sha256, detected=detected,
                    started=t0)
        return res

    def text(self, actor: Actor, raw: bytes, *, ref: str, name: str, label: str) -> Scan:
        t0 = time.monotonic()
        res = self.scanner.scan_text(raw)
        self.record(actor, "secret", res, ref=ref, name=name, detected=label, started=t0)
        return res

    def exempt(self, actor: Actor, *, ref: str, name: str) -> None:
        self.record(actor, "secret", Scan(EXEMPT), ref=ref, name=name, detected="Password")

    def record(self, actor: Actor, kind: str, res: Scan, *, ref: str, name: str, detected: str, ext: str = "",
               size: int | None = None, sha256: str | None = None, started: float | None = None) -> None:
        ms = int((time.monotonic() - started) * 1000) if started is not None else None
        details = {"verdict": res.verdict, "engine": self.scanner.name if res.verdict != EXEMPT else None,
                   "threat": res.threat or None, "reason": res.detail or None, "size": size,
                   "filename_ext": ext or None, "duration_ms": ms}
        audit_id = self.svc.audit(f"{kind}.scan", "success" if res.verdict in (CLEAN, EXEMPT) else "denied", actor,
                                  ref=ref, details={k: v for k, v in details.items() if v is not None})
        self.db.run("INSERT INTO scan_results(ts, kind, ref, name, detected, size, sha256, engine, engine_version,"
                    " verdict, threat, duration_ms, owner_email, audit_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (time.time(), kind, ref, name, detected, size, sha256,
                     "" if res.verdict == EXEMPT else self.scanner.label, self.scanner.version(), res.verdict,
                     res.threat or res.detail, ms, actor.email, audit_id))

    def self_test(self, actor: Actor, folder: Path) -> list[tuple[str, bool]]:
        """Check the engine with harmless samples: it must pass a clean file and catch the industry test file."""
        self.svc.require(actor, Permission.VIEW_SECURITY, stepup=True)
        out: list[tuple[str, bool]] = []
        for label, data, want in (("Passes a clean file", b"Secure Share scanner test", CLEAN),
                                  ("Blocks a test virus file", self.scanner.file_sample, INFECTED)):
            p = Path(folder) / (new_token() + ".q")
            try:
                p.write_bytes(data)
                res = self.scanner.scan_file(p)
            except OSError as exc:
                res = Scan(INFECTED, REALTIME) if antivirus_took(p, exc) else Scan(UNKNOWN, detail="File error")
            finally:
                try:
                    p.unlink()
                except OSError:
                    pass
            out.append((label, res.verdict == want))
        out.append(("Passes clean text", self.scanner.scan_text(b"hello").verdict == CLEAN))
        out.append(("Blocks malicious text", self.scanner.scan_text(self.scanner.text_sample).verdict == INFECTED))
        self.svc.audit("scanner.test", "success" if all(ok for _, ok in out) else "failure", actor,
                       details={"engine": self.scanner.name, "count": sum(ok for _, ok in out)})
        return out

    # ---- auditors and administrators -------------------------------------------------------
    def results(self, actor: Actor, verdict: str | None = None, limit: int = 500) -> list[dict]:
        self.svc.require(actor, Permission.VIEW_AUDIT, stepup=True)
        where, args = ("WHERE verdict=? ", [verdict]) if verdict in VERDICTS else ("", [])
        return self.db.all(f"SELECT * FROM scan_results {where}ORDER BY id DESC LIMIT ?", [*args, limit])

    def counts(self, actor: Actor) -> dict[str, int]:
        self.svc.require(actor, Permission.VIEW_AUDIT)
        out = dict.fromkeys(VERDICTS, 0)
        for r in self.db.all("SELECT verdict, COUNT(*) n FROM scan_results GROUP BY verdict"):
            out[r["verdict"]] = r["n"]
        return out
