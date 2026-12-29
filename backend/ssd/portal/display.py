"""Display helpers that minimise identity exposure."""
from __future__ import annotations

import datetime as _dt


def mask_email(email: str | None) -> str:
    if not email or "@" not in email:
        return "—"
    local, domain = email.split("@", 1)
    keep = local[:2] if len(local) > 2 else local[:1]
    return f"{keep}{'*' * 3}@{domain}"


def mask_text(text: str | None, keep: int = 2) -> str:
    if not text:
        return ""
    return text[:keep] + "*" * max(3, len(text) - keep)


def fmt_ts(ts: float | None) -> str:
    if not ts:
        return "—"
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def fmt_minutes(n: int) -> str:
    """45 -> 45 minutes, 60 -> 1 hour, 360 -> 6 hours, 90 -> 90 minutes."""
    n, unit = (n // 60, "hour") if n % 60 == 0 else (n, "minute")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def fmt_bytes(n: int | None) -> str:
    n = n or 0
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f}".removesuffix(".0") + f" {unit}"
        n /= 1024
    return f"{n} B"


def relative(ts: float | None, now: float) -> str:
    if not ts:
        return "—"
    d = int(ts - now)
    past = d < 0
    d = abs(d)
    if d == 0:
        return "just now"
    if d < 60:
        s = f"{d}s"
    elif d < 3600:
        s = f"{d // 60}m"
    elif d < 86400:
        s = f"{d // 3600}h"
    else:
        s = f"{d // 86400}d"
    return f"{s} ago" if past else f"in {s}"
