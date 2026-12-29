from __future__ import annotations

import logging
import sqlite3

import pytest

from ssd.core.store import AuditStore
from ssd.crypto import new_token
from ssd.logging_setup import RedactingFilter, RedactingFormatter, redact, setup_logging

JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlLXZhbHVl"
ONION = "a" * 50 + "bcdefg"  # 56 base32 chars


@pytest.mark.parametrize("text,secret", [
    (f"token {JWT} here", JWT),
    ("Authorization: Bearer abc.def-ghi_123", "abc.def-ghi_123"),
    (f"connect {ONION}.onion now", ONION),
    (f"share {new_token()} created", None),
    ("key ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST used", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRST"),
    ("login pin=482913 failed", "482913"),
    ("password: hunter2!", "hunter2!"),
    ("client_secret=s3cr3tvalue&x=1", "s3cr3tvalue"),
])
def test_redaction_patterns(text, secret):
    out = redact(text)
    if secret is None:
        tok = text.split()[1]
        assert tok not in out
    else:
        assert secret not in out
    assert "REDACTED" in out


def test_filter_applied_to_args_and_tracebacks(tmp_path):
    setup_logging(tmp_path)
    log = logging.getLogger("t")
    tok = new_token()
    try:
        raise ValueError(f"boom {tok}")
    except ValueError:
        log.exception("failed for %s", JWT)
    for h in logging.getLogger().handlers:
        h.flush()
        assert any(isinstance(f, RedactingFilter) for f in h.filters)
        assert isinstance(h.formatter, RedactingFormatter)
    text = (tmp_path / "logs" / "app.log").read_text()
    assert JWT not in text and tok not in text and "REDACTED" in text


@pytest.fixture
def store(tmp_path):
    return AuditStore(tmp_path / "a.sqlite3", b"k" * 32)


def test_chain_verifies(store):
    for i in range(5):
        store.append("e", "success", actor_upn=f"u{i}@x", details={"count": i})
    assert store.verify_chain() == (True, None)


def _con(store):
    return sqlite3.connect(store.path)


def test_edit_detected(store):
    for i in range(4):
        store.append("e", "success", details={"count": i})
    with _con(store) as c:
        c.execute("UPDATE audit SET outcome='denied' WHERE id=2")
    assert store.verify_chain() == (False, 2)


def test_delete_detected(store):
    for i in range(4):
        store.append("e", "success")
    with _con(store) as c:
        c.execute("DELETE FROM audit WHERE id=2")
    ok, bad = store.verify_chain()
    assert not ok and bad == 3


def test_reorder_detected(store):
    for i in range(3):
        store.append(f"e{i}", "success")
    with _con(store) as c:
        c.execute("UPDATE audit SET id=100 WHERE id=1")
        c.execute("UPDATE audit SET id=1 WHERE id=2")
        c.execute("UPDATE audit SET id=2 WHERE id=100")
    assert store.verify_chain()[0] is False


def test_wrong_key_fails_verification(tmp_path):
    a = AuditStore(tmp_path / "a.sqlite3", b"k" * 32)
    a.append("e", "success")
    assert AuditStore(tmp_path / "a.sqlite3", b"j" * 32).verify_chain()[0] is False


def test_details_allowlist_drops_secrets(store):
    tok = new_token()
    store.append("e", "success", details={"value": "hunter2", "pin": "1234", "token": tok, "reason": f"x {tok}",
                                          "count": 3})
    row = store.query()[0]
    assert "hunter2" not in row["details_json"] and "1234" not in row["details_json"]
    assert tok not in row["details_json"]
    assert '"count":3' in row["details_json"]
