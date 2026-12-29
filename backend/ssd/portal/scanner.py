"""Malware scanning engines. Anything other than an explicit 'clean' verdict is rejected.

defender   Microsoft Defender Antivirus. Files go through MpCmdRun.exe; text goes through AMSI, which scans
           memory, so a secret is never written to disk just to be inspected.
dev-eicar  Development stand-in that only knows the EICAR test string.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from .config import ConfigError, PortalConfig

log = logging.getLogger(__name__)

CLEAN, INFECTED, UNKNOWN = "clean", "infected", "unknown"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
# Harmless sample that AMSI engines report on purpose. Split so this source file never matches itself.
AMSI_SAMPLE = ("AMSI Test Sample: " + "7e72c3ce-861b-4339" + "-8740-0ac1484c1386").encode()
REALTIME = "Removed by real-time protection"
# Harmless stand-in for malware. Tests use it so that real antivirus software doesn't interfere with them.
TEST_MARKER = b"SECURE-SHARE-HARMLESS-TEST-MALWARE"
# Windows error codes
_VIRUS = (225, 226)          # ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
_MISSING = (2, 3)            # file or path not found
_BUSY = (5, 32, 303)         # access denied, sharing violation, delete pending


def _open_error(path: Path) -> int:
    """The Windows error code for opening a file, or 0. Python's open() reports a virus only as EINVAL."""
    if sys.platform != "win32":
        return 0 if Path(path).exists() else 2
    import ctypes  # pragma: no cover - Windows only
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                wintypes.DWORD, wintypes.HANDLE]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.CreateFileW(str(path), 0x80000000, 7, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value:
        return ctypes.get_last_error() or 1
    k32.CloseHandle(handle)
    return 0


def antivirus_took(path: Path, exc: OSError | None = None) -> bool:
    """True when real-time protection locked or removed a file that we wrote to quarantine ourselves."""
    if getattr(exc, "winerror", None) in _VIRUS:
        return True
    for _ in range(10):
        code = _open_error(path)
        if code in _VIRUS or code in _MISSING:
            return True
        if code not in _BUSY:
            return False
        time.sleep(0.3)  # the antivirus may still be deciding
    return False


@dataclass(frozen=True)
class Scan:
    verdict: str
    threat: str = ""
    detail: str = ""


class Scanner(ABC):
    name: str
    label: str

    @abstractmethod
    def scan_file(self, path: Path) -> Scan: ...

    def scan_text(self, data: bytes) -> Scan:
        return Scan(UNKNOWN, detail="This engine cannot inspect text")

    def available(self) -> bool:
        return True

    def version(self) -> str:
        return ""

    def status(self) -> dict[str, str]:
        """Human-readable facts for the Security page. May be slow."""
        return {}

    file_sample = EICAR
    text_sample = EICAR


class DefenderScanner(Scanner):
    name = "defender"
    label = "Microsoft Defender"
    text_sample = AMSI_SAMPLE
    _threat = re.compile(r"^\s*Threat\s*:\s*(\S.*?)\s*$", re.M)
    _found = re.compile(r"found\s+(\d+)\s+threat", re.I)
    ATTEMPTS = 3

    def __init__(self, exe: str, timeout: int = 1800) -> None:
        self.exe = self._newest(os.path.expandvars(exe))
        self.timeout = timeout
        # MpCmdRun fails at random when several copies run at once, so scans take turns.
        self._lock = threading.Lock()
        self._amsi_lock = threading.Lock()
        self._status: tuple[float, dict[str, str]] = (0.0, {})

    @staticmethod
    def _newest(exe: str) -> str:
        """Updated Defender builds live under ProgramData; prefer the newest over the in-box copy."""
        if not exe.lower().replace("/", "\\").endswith("\\windows defender\\mpcmdrun.exe"):
            return exe  # an explicit custom path is used as given
        root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows Defender" / "Platform"

        def key(p: Path) -> list[int]:
            return [int(n) for n in re.findall(r"\d+", p.parent.name)]
        try:
            builds = sorted(root.glob("*/MpCmdRun.exe"), key=key)
        except OSError:
            builds = []
        return str(builds[-1]) if builds else exe

    def available(self) -> bool:
        return Path(self.exe).is_file()

    def version(self) -> str:
        folder = Path(self.exe).parent.name
        return folder if folder[:1].isdigit() else ""

    def scan_file(self, path: Path) -> Scan:
        if not self.available():
            return Scan(UNKNOWN, detail="Microsoft Defender was not found")
        args = [self.exe, "-Scan", "-ScanType", "3", "-File", str(path), "-DisableRemediation"]
        result = Scan(UNKNOWN, detail="Microsoft Defender did not finish the scan")
        with self._lock:
            for attempt in range(self.ATTEMPTS):
                if not Path(path).exists():
                    return Scan(INFECTED, REALTIME)
                try:
                    proc = subprocess.run(args, shell=False, capture_output=True, timeout=self.timeout, check=False,
                                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                except subprocess.TimeoutExpired:
                    return Scan(UNKNOWN, detail="The scan took too long")
                except OSError:
                    return result
                result = self._parse(proc.returncode, proc.stdout or b"", path)
                if result.verdict != UNKNOWN:
                    return result
                if antivirus_took(path):  # can't be scanned because real-time protection already has it
                    return Scan(INFECTED, REALTIME)
                if attempt + 1 < self.ATTEMPTS:
                    time.sleep(1 + attempt)
        log.warning("defender scan did not complete: %s", result.detail)
        return result

    def _parse(self, code: int, stdout: bytes, path: Path) -> Scan:
        out = stdout.replace(b"\x00", b"").decode("latin-1")
        threat = self._threat.search(out)
        found = self._found.search(out)
        if threat or (found and int(found.group(1)) > 0):
            return Scan(INFECTED, threat.group(1)[:120] if threat else "Unnamed threat")
        if code != 0:  # exit code 2 also means "the scan failed", so it is not proof of malware
            return Scan(UNKNOWN, detail=f"Microsoft Defender returned error {code}")
        if not Path(path).exists():
            return Scan(INFECTED, REALTIME)
        if "skipped" in out.lower():
            return Scan(UNKNOWN, detail="Microsoft Defender skipped the file")
        return Scan(CLEAN)

    # ---- text, in memory -------------------------------------------------------------------
    def scan_text(self, data: bytes) -> Scan:
        if sys.platform != "win32":
            return Scan(UNKNOWN, detail="Text inspection needs Windows")
        with self._amsi_lock:
            try:
                # Engines expect scripts as UTF-16, but other content as raw bytes, so check both.
                scores = [_amsi_score(b) for b in (data, data.decode("utf-8", "ignore").encode("utf-16-le")) if b]
            except (OSError, AttributeError) as exc:
                log.warning("AMSI scan did not complete: %s", type(exc).__name__)
                return Scan(UNKNOWN, detail="Windows could not inspect the text")
        return amsi_verdict(None if None in scores else max(scores, default=0))

    def status(self) -> dict[str, str]:
        if sys.platform != "win32":
            return {}
        at, cached = self._status
        if cached and time.monotonic() - at < 300:
            return cached
        script = ("$s=Get-MpComputerStatus;[pscustomobject]@{on=[string]$s.AntivirusEnabled;"
                  "realtime=[string]$s.RealTimeProtectionEnabled;sig=[string]$s.AntivirusSignatureVersion;"
                  "updated=$s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')}|ConvertTo-Json -Compress")
        try:
            proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                                  capture_output=True, timeout=25, check=False,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            d = json.loads(proc.stdout.decode("utf-8", "replace") or "{}")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return {}
        res = {"Antivirus": "on" if d.get("on") == "True" else "off",
               "Real-time protection": "on" if d.get("realtime") == "True" else "off",
               "Definitions": f"{d.get('sig', '')}, updated {d.get('updated', '')}"} if d else {}
        self._status = (time.monotonic(), res)
        return res


def amsi_verdict(score: int | None) -> Scan:
    if score is None:
        return Scan(UNKNOWN, detail="No antivirus is registered to inspect text")
    if score >= 32768:
        return Scan(INFECTED, "Malicious text")
    if 0x4000 <= score <= 0x4FFF:
        return Scan(INFECTED, "Blocked by administrator policy")
    return Scan(CLEAN)


def _amsi_score(data: bytes) -> int | None:  # pragma: no cover - Windows only
    """AMSI_RESULT for a buffer, or None when no antimalware provider is registered."""
    import ctypes
    import winreg
    from ctypes import wintypes
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\AMSI\Providers") as k:
            if winreg.QueryInfoKey(k)[0] == 0:
                return None
    except FileNotFoundError:
        return None
    ctypes.windll.ole32.CoInitializeEx(None, 0)
    amsi = ctypes.WinDLL("amsi.dll")
    handle = ctypes.c_void_p
    amsi.AmsiInitialize.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(handle)]
    amsi.AmsiInitialize.restype = ctypes.HRESULT  # raises OSError on failure
    amsi.AmsiScanBuffer.argtypes = [handle, ctypes.c_void_p, wintypes.ULONG, wintypes.LPCWSTR, handle,
                                    ctypes.POINTER(ctypes.c_int)]
    amsi.AmsiScanBuffer.restype = ctypes.HRESULT
    amsi.AmsiUninitialize.argtypes = [handle]
    amsi.AmsiUninitialize.restype = None
    ctx, result = handle(), ctypes.c_int(0)
    amsi.AmsiInitialize("SecureShare", ctypes.byref(ctx))
    try:
        buf = ctypes.create_string_buffer(data, len(data))
        amsi.AmsiScanBuffer(ctx, buf, len(data), "shared-text", None, ctypes.byref(result))
        ctypes.memset(buf, 0, len(data))
    finally:
        amsi.AmsiUninitialize(ctx)
    return result.value


class DevEicarScanner(Scanner):
    """Development stand-in: flags the EICAR test string. Refused outside development."""

    name = "dev-eicar"
    label = "Test scanner (test files only)"
    file_sample = text_sample = TEST_MARKER

    @staticmethod
    def _match(data: bytes) -> str:
        return "EICAR-Test-File" if EICAR in data else "Harmless-Test-Malware" if TEST_MARKER in data else ""

    def scan_file(self, path: Path) -> Scan:
        tail = b""
        try:
            with open(path, "rb") as f:
                while chunk := f.read(4 * 1024 * 1024):
                    if threat := self._match(tail + chunk):
                        return Scan(INFECTED, threat)
                    tail = (tail + chunk)[-len(EICAR):]
        except OSError as exc:
            if antivirus_took(path, exc):
                return Scan(INFECTED, REALTIME)
            return Scan(UNKNOWN, detail="The file could not be read")
        return Scan(CLEAN)

    def scan_text(self, data: bytes) -> Scan:
        threat = self._match(data)
        return Scan(INFECTED, threat) if threat else Scan(CLEAN)


def get_scanner(cfg: PortalConfig) -> Scanner:
    if cfg.scanner == "defender":
        return DefenderScanner(cfg.defender_path)
    if cfg.scanner == "dev-eicar" and cfg.is_dev:
        return DevEicarScanner()
    raise ConfigError("scanner not permitted")
