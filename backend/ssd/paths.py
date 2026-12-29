"""Repository-relative paths, PyInstaller aware."""
from __future__ import annotations

import sys
from pathlib import Path


def _root() -> Path:
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return Path(meipass)
    return Path(__file__).resolve().parents[2]


REPO_ROOT = _root()
BACKEND_ROOT = REPO_ROOT / "backend"
FRONTEND_ROOT = REPO_ROOT / "frontend"
CONFIG_ROOT = REPO_ROOT / "config"
