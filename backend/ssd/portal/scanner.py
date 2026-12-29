"""Malware scanning. Anything other than an explicit 'clean' verdict is rejected."""
from __future__ import annotations

import logging
import os
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path

from .config import ConfigError, PortalConfig

log = logging.getLogger(__name__)

CLEAN, INFECTED, UNKNOWN = "clean", "infected", "unknown"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


class Scanner(ABC):
    name: str

    @abstractmethod
    def scan(self, path: Path) -> str: ...

    def available(self) -> bool:
        return True


class DefenderScanner(Scanner):
    name = "defender"

    def __init__(self, exe: str, timeout: int = 300) -> None:
        self.exe = os.path.expandvars(exe)
        self.timeout = timeout

    def available(self) -> bool:
        return Path(self.exe).is_file()

    def scan(self, path: Path) -> str:
        if not self.available():
            return UNKNOWN
        args = [self.exe, "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"]
        try:
            proc = subprocess.run(args, shell=False, capture_output=True, timeout=self.timeout, check=False)
        except (OSError, subprocess.TimeoutExpired):
            log.warning("defender scan did not complete")
            return UNKNOWN
        if proc.returncode == 0:
            return CLEAN
        if proc.returncode == 2:
            return INFECTED
        return UNKNOWN


class DevEicarScanner(Scanner):
    """Development stand-in: flags the EICAR test string. Refused outside development."""

    name = "dev-eicar"

    def scan(self, path: Path) -> str:
        try:
            data = Path(path).read_bytes()
        except OSError:
            return UNKNOWN
        return INFECTED if EICAR in data else CLEAN


def get_scanner(cfg: PortalConfig) -> Scanner:
    if cfg.scanner == "defender":
        return DefenderScanner(cfg.defender_path)
    if cfg.scanner == "dev-eicar" and cfg.is_dev:
        return DevEicarScanner()
    raise ConfigError("scanner not permitted")
