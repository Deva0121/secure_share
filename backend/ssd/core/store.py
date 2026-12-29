"""HMAC-SHA256 chained audit log on SQLite (Part B rules 10 and 11)."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..logging_setup import redact

GENESIS = "0" * 64

DETAIL_ALLOWLIST = frozenset({
    "reason", "kind", "role", "target", "count", "size", "format", "recipient_count",
    "expires_minutes", "view_seconds", "one_time", "status", "request_id", "secret_id",
    "file_id", "verdict", "mode", "ip", "path", "filters", "method", "purpose", "error",
    "require_approval", "sealed", "previous_role", "action", "retry_after", "attempts",
    "filename_ext", "environment", "engine", "threat", "duration_ms",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts REAL NOT NULL,
  event TEXT NOT NULL,
  outcome TEXT NOT NULL,
  actor_oid TEXT,
  actor_upn TEXT,
  share_ref TEXT,
  details_json TEXT NOT NULL,
  prev_mac TEXT NOT NULL,
  mac TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_event ON audit(event);
"""


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def filter_details(details: dict | None) -> dict:
    out: dict[str, Any] = {}
    for k, v in (details or {}).items():
        if k not in DETAIL_ALLOWLIST:
            continue
        if isinstance(v, bool) or isinstance(v, (int, float)) or v is None:
            out[k] = v
        else:
            out[k] = redact(str(v))[:200]
    return out


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=30, isolation_level=None, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA secure_delete=ON")
    con.execute("PRAGMA busy_timeout=30000")
    return con


class AuditStore:
    def __init__(self, path: Path, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("audit HMAC key must be at least 32 bytes")
        self.path = Path(path)
        self._key = key
        self._lock = threading.Lock()
        with self._con() as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(_SCHEMA)

    @contextmanager
    def _con(self) -> Iterator[sqlite3.Connection]:
        con = connect(self.path)
        try:
            yield con
        finally:
            con.close()

    def _mac(self, prev_mac: str, row: dict) -> str:
        msg = (prev_mac + canonical_json(row)).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    @staticmethod
    def _row_for_mac(r: dict) -> dict:
        return {k: r[k] for k in ("id", "ts", "event", "outcome", "actor_oid", "actor_upn",
                                  "share_ref", "details_json")}

    def append(self, event: str, outcome: str, *, actor_oid: str | None = None,
               actor_upn: str | None = None, ref: str | None = None,
               details: dict | None = None) -> int:
        details_json = canonical_json(filter_details(details))
        with self._lock, self._con() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                last = con.execute("SELECT id, mac FROM audit ORDER BY id DESC LIMIT 1").fetchone()
                prev_mac = last["mac"] if last else GENESIS
                new_id = (last["id"] + 1) if last else 1
                row = {"id": new_id, "ts": round(time.time(), 6), "event": event, "outcome": outcome,
                       "actor_oid": actor_oid, "actor_upn": actor_upn, "share_ref": ref,
                       "details_json": details_json}
                mac = self._mac(prev_mac, row)
                con.execute(
                    "INSERT INTO audit(id, ts, event, outcome, actor_oid, actor_upn, share_ref,"
                    " details_json, prev_mac, mac) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (new_id, row["ts"], event, outcome, actor_oid, actor_upn, ref, details_json,
                     prev_mac, mac))
                con.execute("COMMIT")
                return new_id
            except Exception:
                con.execute("ROLLBACK")
                raise

    def verify_chain(self) -> tuple[bool, int | None]:
        prev = GENESIS
        expected_id = 1
        with self._con() as con:
            for r in con.execute("SELECT * FROM audit ORDER BY id"):
                d = dict(r)
                if d["id"] != expected_id or not hmac.compare_digest(d["prev_mac"], prev):
                    return False, d["id"]
                if not hmac.compare_digest(self._mac(prev, self._row_for_mac(d)), d["mac"]):
                    return False, d["id"]
                prev = d["mac"]
                expected_id += 1
        return True, None

    def query(self, *, since: float | None = None, until: float | None = None,
              event: str | None = None, actor: str | None = None, outcome: str | None = None,
              limit: int = 500) -> list[dict]:
        sql = "SELECT * FROM audit WHERE 1=1"
        args: list[Any] = []
        if since is not None:
            sql += " AND ts >= ?"; args.append(since)
        if until is not None:
            sql += " AND ts <= ?"; args.append(until)
        if event:
            sql += " AND event LIKE ?"; args.append(event.replace("%", "") + "%")
        if actor:
            sql += " AND actor_upn LIKE ?"; args.append("%" + actor.replace("%", "") + "%")
        if outcome:
            sql += " AND outcome = ?"; args.append(outcome)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(int(limit), 10000)))
        with self._con() as con:
            return [dict(r) for r in con.execute(sql, args)]

    def get(self, event_id: int) -> dict | None:
        with self._con() as con:
            r = con.execute("SELECT * FROM audit WHERE id=?", (event_id,)).fetchone()
            return dict(r) if r else None

    def distinct_events(self) -> list[str]:
        with self._con() as con:
            return [r[0] for r in con.execute("SELECT DISTINCT event FROM audit ORDER BY event")]
