"""Logging with mandatory redaction on every handler."""
from __future__ import annotations

import logging
import logging.handlers
import re
from pathlib import Path

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED-JWT]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)\b(pin|password|passwd|pwd|secret|client_secret|code_verifier|code|token|value)(\s*[=:]\s*)[^\s&,;'\"]+"),
     r"\1\2[REDACTED]"),
    (re.compile(r"\b[a-z2-7]{56}(?:\.onion)?\b"), "[REDACTED-ONION]"),
    (re.compile(r"\b[A-Z2-7]{52}\b"), "[REDACTED-KEY]"),
    (re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"), "[REDACTED-TOKEN]"),
    (re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])"), "[REDACTED-KEY]"),
]


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # malformed args: drop them rather than leak
            msg = str(record.msg)
        record.msg = redact(msg)
        record.args = None
        return True


class RedactingFormatter(logging.Formatter):
    """Also redacts tracebacks and exception text."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


_FMT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def setup_logging(data_dir: Path | None, level: int = logging.INFO) -> logging.Logger:
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if data_dir is not None:
        log_dir = Path(data_dir) / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.handlers.RotatingFileHandler(
            log_dir / "app.log", maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"))
    for h in handlers:
        h.addFilter(RedactingFilter())
        h.setFormatter(RedactingFormatter(_FMT))
        root.addHandler(h)
    for noisy in ("waitress", "stem", "urllib3", "werkzeug"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    return root
