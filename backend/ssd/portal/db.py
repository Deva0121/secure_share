"""Portal SQLite database (WAL, secure_delete)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from ..core.store import connect

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY, oid TEXT NOT NULL, upn TEXT NOT NULL, name TEXT NOT NULL,
  roles TEXT NOT NULL, csrf TEXT NOT NULL, created_at REAL NOT NULL, last_seen REAL NOT NULL,
  auth_time REAL NOT NULL, mfa INTEGER NOT NULL DEFAULT 0, dev INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS sessions_upn ON sessions(upn);
CREATE TABLE IF NOT EXISTS oidc_pending (
  id_hash TEXT PRIMARY KEY, state TEXT NOT NULL, nonce TEXT NOT NULL, verifier TEXT NOT NULL,
  created_at REAL NOT NULL, purpose TEXT NOT NULL, next_url TEXT NOT NULL, session_hash TEXT
);
CREATE TABLE IF NOT EXISTS app_access (
  email TEXT PRIMARY KEY, oid TEXT, name TEXT, role TEXT NOT NULL, status TEXT NOT NULL,
  granted_by TEXT NOT NULL, granted_at REAL NOT NULL, expires_at REAL, justification TEXT,
  ticket TEXT
);
CREATE TABLE IF NOT EXISTS access_history (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, email TEXT NOT NULL, action TEXT NOT NULL,
  role TEXT, actor TEXT NOT NULL, justification TEXT, ticket TEXT
);
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY, owner_oid TEXT NOT NULL, owner_email TEXT NOT NULL, name TEXT NOT NULL,
  type TEXT NOT NULL, wrapped_dek BLOB, ciphertext BLOB, created_at REAL NOT NULL,
  expires_at REAL NOT NULL, view_seconds INTEGER NOT NULL, one_time INTEGER NOT NULL,
  require_approval INTEGER NOT NULL, pin_hash TEXT, require_fresh_auth INTEGER NOT NULL,
  allow_copy INTEGER NOT NULL, status TEXT NOT NULL, sealed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS secrets_owner ON secrets(owner_oid);
CREATE TABLE IF NOT EXISTS secret_recipients (
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE, email TEXT NOT NULL,
  status TEXT NOT NULL, views INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(secret_id, email)
);
CREATE INDEX IF NOT EXISTS recipients_email ON secret_recipients(email);
CREATE TABLE IF NOT EXISTS access_requests (
  id TEXT PRIMARY KEY, secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
  recipient_email TEXT NOT NULL, justification TEXT NOT NULL, status TEXT NOT NULL,
  created_at REAL NOT NULL, decided_at REAL, decided_by TEXT, grant_expires_at REAL,
  unlocked INTEGER NOT NULL DEFAULT 0, pin_failures INTEGER NOT NULL DEFAULT 0,
  pin_locked_until REAL NOT NULL DEFAULT 0, view_ends_at REAL
);
CREATE INDEX IF NOT EXISTS requests_secret ON access_requests(secret_id);
CREATE TABLE IF NOT EXISTS pgp_keys (
  email TEXT PRIMARY KEY, x25519_pub BLOB NOT NULL, ed25519_pub BLOB NOT NULL,
  mlkem_pub BLOB, mldsa_pub BLOB,
  fingerprint TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS secret_packages (
  secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE, email TEXT NOT NULL,
  package BLOB NOT NULL, PRIMARY KEY(secret_id, email)
);
CREATE TABLE IF NOT EXISTS files (
  id TEXT PRIMARY KEY, owner_oid TEXT NOT NULL, owner_email TEXT NOT NULL, filename TEXT NOT NULL,
  size INTEGER NOT NULL, sha256 TEXT NOT NULL, wrapped_dek BLOB, storage_name TEXT,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL, scan_verdict TEXT NOT NULL,
  sealed INTEGER NOT NULL DEFAULT 0, detected TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS file_packages (
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE, email TEXT NOT NULL,
  package BLOB NOT NULL, PRIMARY KEY(file_id, email)
);
CREATE TABLE IF NOT EXISTS file_recipients (
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE, email TEXT NOT NULL,
  downloads INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(file_id, email)
);
CREATE INDEX IF NOT EXISTS file_recipients_email ON file_recipients(email);
CREATE TABLE IF NOT EXISTS share_networks (
  id INTEGER PRIMARY KEY, network TEXT NOT NULL UNIQUE, label TEXT NOT NULL, added_by TEXT NOT NULL,
  added_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS network_approvers (
  email TEXT PRIMARY KEY, team TEXT NOT NULL, added_by TEXT NOT NULL, added_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS network_tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT NOT NULL, network TEXT NOT NULL, label TEXT NOT NULL,
  reason TEXT NOT NULL, requested_by TEXT NOT NULL, requested_at REAL NOT NULL, status TEXT NOT NULL, closed_at REAL
);
CREATE UNIQUE INDEX IF NOT EXISTS network_tickets_open ON network_tickets(network) WHERE status='pending';
CREATE TABLE IF NOT EXISTS network_decisions (
  ticket_id INTEGER NOT NULL REFERENCES network_tickets(id), team TEXT NOT NULL, email TEXT NOT NULL,
  approved INTEGER NOT NULL, note TEXT NOT NULL, decided_at REAL NOT NULL, PRIMARY KEY(ticket_id, team)
);
CREATE TABLE IF NOT EXISTS network_ticket_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id INTEGER NOT NULL REFERENCES network_tickets(id), ts REAL NOT NULL,
  email TEXT NOT NULL, kind TEXT NOT NULL, text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS network_ticket_events_ticket ON network_ticket_events(ticket_id);
CREATE TABLE IF NOT EXISTS portal_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS scan_results (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL, name TEXT NOT NULL,
  detected TEXT NOT NULL, size INTEGER, sha256 TEXT, engine TEXT NOT NULL, engine_version TEXT NOT NULL,
  verdict TEXT NOT NULL, threat TEXT NOT NULL, duration_ms INTEGER, owner_email TEXT NOT NULL, audit_id INTEGER
);
CREATE INDEX IF NOT EXISTS scan_results_verdict ON scan_results(verdict);
CREATE TABLE IF NOT EXISTS issued_keys (fingerprint TEXT PRIMARY KEY, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY, email TEXT NOT NULL, ts REAL NOT NULL, kind TEXT NOT NULL,
  ref TEXT, text TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS notifications_email ON notifications(email, read);
"""


# Columns added after the first release: (table, column, definition).
MIGRATIONS = (("share_networks", "ticket_id", "INTEGER"),
              ("network_tickets", "priority", "TEXT NOT NULL DEFAULT 'medium'"), ("network_tickets", "assignee", "TEXT"),
              ("pgp_keys", "mlkem_pub", "BLOB"), ("pgp_keys", "mldsa_pub", "BLOB"),
              ("files", "sealed", "INTEGER NOT NULL DEFAULT 0"), ("files", "detected", "TEXT NOT NULL DEFAULT ''"))


class PortalDB:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as con:
            con.execute("PRAGMA journal_mode=WAL")
            con.executescript(SCHEMA)
            for table, column, ddl in MIGRATIONS:
                if column not in {r["name"] for r in con.execute(f"PRAGMA table_info({table})")}:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        con = connect(self.path)
        try:
            yield con
        finally:
            con.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Single serialised write transaction (BEGIN IMMEDIATE)."""
        with self.connect() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield con
                con.execute("COMMIT")
            except BaseException:
                con.execute("ROLLBACK")
                raise

    def all(self, sql: str, args: tuple | list = ()) -> list[dict[str, Any]]:
        with self.connect() as con:
            return [dict(r) for r in con.execute(sql, args)]

    def one(self, sql: str, args: tuple | list = ()) -> dict[str, Any] | None:
        with self.connect() as con:
            r = con.execute(sql, args).fetchone()
            return dict(r) if r else None

    def run(self, sql: str, args: tuple | list = ()) -> int:
        with self.tx() as con:
            return con.execute(sql, args).rowcount
