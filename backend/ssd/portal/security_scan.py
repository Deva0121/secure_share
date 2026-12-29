"""Security self-check: python -m ssd.portal.security_scan <outdir>

Runs the pytest suite to junit.xml, a dependency CVE audit against packaging/requirements.lock
(pip-audit, when installed), and checks that the configured malware scanner is available.
Writes <outdir>/report.json and, when SSD_PORTAL_CONFIG is set, a copy to <data_dir>/security-scan/.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from ..paths import REPO_ROOT


def _pytest(out: Path) -> dict:
    junit = out / "junit.xml"
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", f"--junitxml={junit}"], cwd=REPO_ROOT,
                          capture_output=True, text=True, timeout=1800, shell=False)
    res = {"exit_code": proc.returncode, "tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    if junit.is_file():
        root = ET.parse(junit).getroot()
        suite = root if root.tag == "testsuite" else root.find("testsuite")
        if suite is not None:
            for k in ("tests", "failures", "errors", "skipped"):
                res[k] = int(suite.get(k, 0))
    return res


def _deps(out: Path) -> dict:
    lock = REPO_ROOT / "packaging" / "requirements.lock"
    tool = shutil.which("pip-audit")
    if tool is None:
        return {"status": "not_run", "reason": "pip-audit is not installed"}
    args = [tool, "--format", "json", "--progress-spinner", "off"]
    if lock.is_file():
        args += ["-r", str(lock), "--require-hashes"]
    proc = subprocess.run(args, capture_output=True, text=True, timeout=900, shell=False)
    (out / "pip-audit.json").write_text(proc.stdout or "{}", encoding="utf-8")
    try:
        vulns = sum(len(d.get("vulns", [])) for d in json.loads(proc.stdout or "{}").get("dependencies", []))
    except ValueError:
        vulns = -1
    return {"status": "ok" if vulns == 0 else "findings", "vulnerabilities": vulns}


def _scanner() -> dict:
    try:
        from .config import load_config
        from .scanner import get_scanner
        cfg = load_config()
        s = get_scanner(cfg)
        return {"name": s.name, "available": s.available(), "data_dir": str(cfg.data_dir)}
    except Exception as exc:  # report, never crash the scan
        return {"name": "unknown", "available": False, "error": type(exc).__name__}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[0]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    scanner = _scanner()
    report = {"generated_at": time.time(), "tests": _pytest(out), "dependencies": _deps(out), "scanner": scanner}
    report["passed"] = (report["tests"]["exit_code"] == 0 and report["dependencies"].get("status") in ("ok", "not_run")
                        and scanner.get("available", False))
    text = json.dumps(report, indent=2)
    (out / "report.json").write_text(text, encoding="utf-8")
    if scanner.get("data_dir"):
        dd = Path(scanner["data_dir"]) / "security-scan"
        dd.mkdir(parents=True, exist_ok=True)
        (dd / "report.json").write_text(text, encoding="utf-8")
    print(text)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
