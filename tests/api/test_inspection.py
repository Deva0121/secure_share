"""Everything except passwords is inspected, malware never gets through, and auditors keep the results."""
from __future__ import annotations

import csv
import io
import os
import sys
from pathlib import Path

import pytest

from conftest import DOMAIN, stepup
from ssd.portal import scanner as sc
from ssd.portal.inspection import detect_type, runs_code
from ssd.portal.scanner import CLEAN, INFECTED, TEST_MARKER, UNKNOWN, DefenderScanner, Scan, amsi_verdict

BOB = f"bob@{DOMAIN}"


def send(b, files, **kw):
    return b.post("/files/upload", {"recipients": BOB, "expires_hours": "24",
                                    "files": [(io.BytesIO(c), n) for n, c in files]},
                  content_type="multipart/form-data", **kw)


def secret(b, type_, value, **kw):
    return b.post("/secrets/new", {"name": "item", "type": type_, "value": value, "recipients": BOB,
                                   "expires_minutes": "60", "view_seconds": "30", **kw})


# ---- what is inspected ------------------------------------------------------------------------
@pytest.mark.parametrize("name,content", [
    ("tool.exe", b"MZ\x90\x00program"), ("run.ps1", b"Write-Host hi"), ("macro.docm", b"PK\x03\x04zip"),
    ("noext", b"\x00\x01\x02"), ("a.iso", b"\x00" * 5000), ("page.html", b"<script>1</script>"),
])
def test_every_file_type_is_accepted_when_clean(login, portal, name, content):
    send(login("alice"), [(name, content)])
    f = portal.db.one("SELECT * FROM files")
    assert f["filename"] == name and f["scan_verdict"] == "clean"
    r = portal.db.one("SELECT * FROM scan_results")
    assert (r["kind"], r["verdict"], r["ref"], len(r["sha256"])) == ("file", "clean", f["id"], 64)


def test_one_bad_file_does_not_stop_the_others(login, portal):
    bob = login("bob")
    r = send(login("alice"), [("ok.txt", b"fine"), ("bad.zip", b"xx" + TEST_MARKER), ("ok2.txt", b"fine")],
             headers={"Accept": "application/json"})
    got = [(x["name"], x["ok"], x["verdict"]) for x in r.get_json()["results"]]
    assert got == [("ok.txt", True, "clean"), ("bad.zip", False, "infected"), ("ok2.txt", True, "clean")]
    assert portal.db.one("SELECT COUNT(*) n FROM files")["n"] == 2
    assert "2 files" in bob.get("/settings/notifications").get_data(as_text=True)
    assert list((Path(portal.cfg.data_dir) / "quarantine").iterdir()) == []


def test_blocked_file_tells_nobody_but_the_sender(login, portal):
    login("bob")
    send(login("alice"), [("bad.exe", TEST_MARKER)])
    assert portal.db.one("SELECT COUNT(*) n FROM notifications")["n"] == 0


@pytest.mark.parametrize("type_", ["api_key", "text", "connection", "certificate"])
def test_text_secrets_are_inspected(login, portal, type_):
    alice = login("alice")
    r = secret(alice, type_, "x " + TEST_MARKER.decode())
    assert r.status_code == 400 and "antivirus found malware" in r.get_data(as_text=True)
    assert portal.db.one("SELECT COUNT(*) n FROM secrets")["n"] == 0
    assert secret(alice, type_, "harmless").status_code == 200
    rows = portal.db.all("SELECT * FROM scan_results ORDER BY id")
    assert [x["verdict"] for x in rows] == ["infected", "clean"]
    assert all(x["sha256"] is None and x["size"] is None for x in rows)  # would help guess a short secret


def test_passwords_are_never_inspected_but_are_recorded(login, portal, monkeypatch):
    def boom(*a):
        raise AssertionError("a password reached the scanner")
    monkeypatch.setattr(portal.scanner, "scan_text", boom)
    assert secret(login("alice"), "password", "Hunter2!").status_code == 200
    assert portal.db.one("SELECT verdict FROM scan_results")["verdict"] == "exempt"


@pytest.mark.parametrize("value", ["line one\nline two", "x" * 257])
def test_password_type_cannot_carry_other_content(login, portal, value):
    r = secret(login("alice"), "password", value)
    assert r.status_code == 400 and "one line" in r.get_data(as_text=True)


def test_nothing_is_shared_when_the_engine_cannot_inspect(login, portal, monkeypatch):
    alice = login("alice")
    monkeypatch.setattr(portal.scanner, "scan_text", lambda d: Scan(UNKNOWN, detail="offline"))
    monkeypatch.setattr(portal.scanner, "scan_file", lambda p: Scan(UNKNOWN, detail="offline"))
    assert secret(alice, "api_key", "k").status_code == 400
    send(alice, [("a.txt", b"a")])
    assert portal.db.one("SELECT (SELECT COUNT(*) FROM secrets) + (SELECT COUNT(*) FROM files) n")["n"] == 0


def test_secret_value_never_reaches_scan_results(login, portal):
    secret(login("alice"), "api_key", "UNIQUE-VALUE-77")
    assert b"UNIQUE-VALUE-77" not in b"".join(p.read_bytes() for p in Path(portal.cfg.data_dir).glob("*.sqlite3*"))


@pytest.mark.parametrize("head,ext,label,code", [
    (b"MZ\x90", "exe", "Program", True), (b"MZ\x90", "pdf", "Program disguised as .pdf", True),
    (b"%PDF-1.7", "pdf", "PDF", False), (b"echo hi", "bat", "Script", True), (b"hello", "txt", "Text", False),
    (b"\x00\x01", "bin", "Other data", False)])
def test_detect_type(head, ext, label, code):
    assert detect_type(head, ext) == label and runs_code(label) is code


# ---- auditors ----------------------------------------------------------------------------------
def test_auditor_reads_results_and_user_cannot(login, portal):
    alice = login("alice")
    send(alice, [("report.pdf", b"%PDF ok"), ("bad.exe", TEST_MARKER)])
    assert alice.get("/audit/scans").status_code == 403
    aud = login("aud", role="auditor")
    portal.db.run("UPDATE sessions SET auth_time=0")
    assert "/auth/stepup" in aud.get("/audit/scans").headers["Location"]
    stepup(aud)
    html = aud.get("/audit/scans").get_data(as_text=True)
    assert "report.pdf" in html and "bad.exe" in html and "Harmless-Test-Malware" in html
    blocked = aud.get("/audit/scans?result=infected").get_data(as_text=True)
    assert "bad.exe" in blocked and "report.pdf" not in blocked
    out = aud.post("/audit/scans/export", {"result": ""}).get_data().decode("utf-8-sig")
    assert {r[3] for r in list(csv.reader(io.StringIO(out)))[1:]} == {"report.pdf", "bad.exe"}


def test_every_result_links_to_the_tamper_evident_log(login, portal):
    send(login("alice"), [("bad.exe", TEST_MARKER)])
    r = portal.db.one("SELECT * FROM scan_results")
    e = portal.audit.get(r["audit_id"])
    assert (e["event"], e["outcome"], e["share_ref"]) == ("file.scan", "denied", r["ref"])
    assert "Harmless-Test-Malware" in e["details_json"] and portal.audit.verify_chain()[0]


def test_scanner_self_test_is_for_administrators(login, portal):
    assert login("bob").post("/admin/security/test-scanner").status_code == 403
    admin = login("admin")
    stepup(admin)
    admin.post("/admin/security/test-scanner")
    assert "passed all 4 checks" in admin.get("/admin/security").get_data(as_text=True)
    assert list((Path(portal.cfg.data_dir) / "quarantine").iterdir()) == []


@pytest.mark.parametrize("role,sees,hidden", [
    ("user", ["Share a secret"], ["/audit/scans", "/admin/access"]),
    ("administrator", ["/admin/access", "/audit/scans", "Share a secret"], []),
    ("auditor", ["/audit/scans", "Open event log"], ["/secrets/new", "/admin/access"])])
def test_each_role_gets_its_own_home(login, role, sees, hidden):
    html = login("someone", role=role).get("/dashboard").get_data(as_text=True)
    assert all(s in html for s in sees) and not any(h in html for h in hidden)


def test_developer_sign_in_can_pick_a_role_only_in_domain_mode(make_app):
    from conftest import Browser
    for source, expected in (("domain", "auditor"), ("managed", None)):
        app = make_app(access_source=source)
        b = Browser(app)
        b.refresh_csrf()
        b.post("/auth/dev-login", {"email": f"new-{source}@{DOMAIN}", "role": "auditor"})
        row = app.extensions["ssp"].db.one("SELECT role FROM app_access WHERE email=?", (f"new-{source}@{DOMAIN}",))
        assert (row["role"] if row else None) == expected


def test_secret_field_is_hidden_by_default(login):
    html = login("alice").get("/secrets/new").get_data(as_text=True)
    assert 'id="value"' in html and "secret-input" in html
    css = (Path(__file__).parents[2] / "frontend/styles/base.css").read_text(encoding="utf-8")
    assert ".secret-input { -webkit-text-security: disc; }" in css


# ---- Microsoft Defender adapter ------------------------------------------------------------------
THREAT = "Scanning x found 1 threats.\nThreat                  : Virus:DOS/EICAR_Test_File\n"


@pytest.mark.parametrize("code,out,verdict,threat", [
    (0, "Scan finished.\nScanning x found no threats.", CLEAN, ""),
    (2, THREAT, INFECTED, "Virus:DOS/EICAR_Test_File"),
    (0, THREAT, INFECTED, "Virus:DOS/EICAR_Test_File"),
    (2, "CmdTool: Failed with hr = 0x80508023.", UNKNOWN, ""),   # exit code 2 is not proof of malware
    (0, "Scanning x was skipped.", UNKNOWN, "")])
def test_defender_output(tmp_path, code, out, verdict, threat):
    f = tmp_path / "x"
    f.write_bytes(b"x")
    for raw in (out.encode(), out.encode("utf-16-le")):
        r = DefenderScanner(str(tmp_path / "e.exe"))._parse(code, raw, f)
        assert (r.verdict, r.threat) == (verdict, threat)


def test_defender_file_removed_by_realtime_protection_is_malware(tmp_path):
    exe = tmp_path / "e.exe"
    exe.write_bytes(b"")
    assert DefenderScanner(str(exe)).scan_file(tmp_path / "gone").verdict == INFECTED


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script as the engine")
def test_defender_retries_a_failed_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(sc.time, "sleep", lambda s: None)
    exe, n, f = tmp_path / "engine", tmp_path / "n", tmp_path / "x"
    f.write_bytes(b"x")
    exe.write_text(f'#!/bin/sh\necho x >> {n}\n[ $(wc -l < {n}) -ge 3 ] && echo "found no threats" && exit 0\nexit 2\n')
    os.chmod(exe, 0o755)
    s = DefenderScanner(str(exe))
    assert s.scan_file(f).verdict == CLEAN
    n.unlink()
    exe.write_text("#!/bin/sh\nexit 2\n")
    assert s.scan_file(f).verdict == UNKNOWN


def test_newest_defender_build_is_used(tmp_path, monkeypatch):
    monkeypatch.setenv("ProgramData", str(tmp_path))
    for v in ("4.18.9.1-0", "4.18.26050.3-0", "4.18.2301.6-0"):
        d = tmp_path / "Microsoft/Windows Defender/Platform" / v
        d.mkdir(parents=True)
        (d / "MpCmdRun.exe").write_bytes(b"")
    s = DefenderScanner(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
    assert "4.18.26050.3-0" in s.exe and s.version() == "4.18.26050.3-0"


@pytest.mark.parametrize("score,verdict", [(0, CLEAN), (1, CLEAN), (32767, CLEAN), (32768, INFECTED), (40000, INFECTED),
                                           (0x4000, INFECTED), (None, UNKNOWN)])
def test_amsi_scores(score, verdict):
    assert amsi_verdict(score).verdict == verdict


@pytest.mark.skipif(sys.platform == "win32", reason="AMSI exists on Windows")
def test_text_fails_closed_without_amsi(tmp_path):
    assert DefenderScanner(str(tmp_path / "e")).scan_text(b"x").verdict == UNKNOWN


def test_antivirus_blocking_the_upload_itself_counts_as_malware(login, portal, monkeypatch):
    def refuse(*a):
        e = OSError("virus")
        e.winerror = 225
        raise e
    monkeypatch.setattr(portal.files, "_receive", refuse)
    send(login("alice"), [("bad.exe", b"x")])
    assert portal.db.one("SELECT verdict, threat FROM scan_results") == {
        "verdict": "infected", "threat": "Removed by real-time protection"}


@pytest.mark.parametrize("codes,taken", [
    ([225], True), ([226], True), ([2], True),          # locked as a virus, or already deleted
    ([5, 5, 2], True), ([32, 225], True), ([32, 0], False),   # still busy, then decided
    ([0], False), ([5] * 10, False), ([1], False)])
def test_realtime_protection_is_recognised_by_windows_error_code(tmp_path, monkeypatch, codes, taken):
    seq = iter(codes)
    monkeypatch.setattr(sc, "_open_error", lambda p: next(seq))
    monkeypatch.setattr(sc.time, "sleep", lambda s: None)
    assert sc.antivirus_took(tmp_path / "x", OSError(22, "Invalid argument")) is taken


def test_locked_file_is_recorded_as_malware_not_unknown(login, portal, monkeypatch):
    """What Windows does with a real virus: the file exists, but opening it fails with a bare EINVAL."""
    real = open

    def locked(path, mode="r", *a, **k):
        if str(path).endswith(".q") and "r" in mode:
            raise OSError(22, "Invalid argument")
        return real(path, mode, *a, **k)
    monkeypatch.setattr(sc, "open", locked, raising=False)
    monkeypatch.setattr(sc, "_open_error", lambda p: 225)
    send(login("alice"), [("bad.exe", b"x")])
    assert portal.db.one("SELECT verdict, threat FROM scan_results") == {
        "verdict": "infected", "threat": "Removed by real-time protection"}
    assert portal.db.one("SELECT COUNT(*) n FROM files")["n"] == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows API")
def test_windows_error_codes_on_ordinary_files(tmp_path):
    f = tmp_path / "x"
    assert sc._open_error(f) == 2
    f.write_bytes(b"ok")
    assert sc._open_error(f) == 0


def test_defender_reports_a_locked_file_as_malware(tmp_path, monkeypatch):
    exe, f = tmp_path / "e.exe", tmp_path / "x"
    exe.write_bytes(b""), f.write_bytes(b"x")
    monkeypatch.setattr(sc.subprocess, "run", lambda *a, **k: sc.subprocess.CompletedProcess(a, 2, b"Failed", b""))
    monkeypatch.setattr(sc, "_open_error", lambda p: 225)
    assert DefenderScanner(str(exe)).scan_file(f) == Scan(INFECTED, "Removed by real-time protection")
