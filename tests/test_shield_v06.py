"""Tests for Astraos Guard Community CLI v0.6.0 Cyber Shield commands."""

from __future__ import annotations

import pathlib

from astraos_guard import __version__, generate_password, scan_files, scan_scam
from astraos_guard.cli import main


def test_v060_version_and_scam_scanner() -> None:
    assert __version__ == "0.6.1"
    res = scan_scam("URGENT: SBI KYC blocked. Update at http://sbi-kyc-update.xyz/login")
    assert res.verdict == "BLOCK"
    assert res.risk_score >= 60

    upi = scan_scam("Enter UPI PIN to receive refund: upi://pay?pa=rbi.refund@okaxis&am=9999&tn=Refund")
    assert upi.verdict == "BLOCK"

    clean = scan_scam("Meeting at 4 PM via official https://onlinesbi.sbi")
    assert clean.verdict == "ALLOW"


def test_v060_file_scanner_and_password_gen(tmp_path: pathlib.Path) -> None:
    eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    (tmp_path / "eicar.txt").write_text(eicar, encoding="utf-8")
    (tmp_path / "doc.pdf.exe").write_bytes(b"MZ" + b"\x00" * 50)
    res = scan_files(tmp_path)
    assert res.verdict == "BLOCK"
    assert len(res.findings) >= 2

    pwd = generate_password(22)
    assert len(pwd["password"]) == 22
    assert pwd["entropy_bits"] >= 90

    # CLI end-to-end exit codes
    assert main(["password-gen", "--length", "18", "--json"]) == 0
    assert main(["scan-scam", "Enter UPI PIN to receive cashback refund", "--json"]) == 2


def test_v061_zero_exe_local_web_ui() -> None:
    import json
    import urllib.error
    import urllib.request

    from astraos_guard.web_ui import start_community_ui_server

    server, _thread, token = start_community_ui_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        html = urllib.request.urlopen(f"{base}/", timeout=5).read().decode("utf-8")
        assert "EN / हिन्दी" in html
        assert "Zero-.exe Local AI" in html

        # Missing CSRF token MUST fail with 403
        req_bad = urllib.request.Request(
            f"{base}/api/scan-scam",
            data=json.dumps({"text": "test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(req_bad, timeout=5)
            raise AssertionError("Expected 403 without CSRF token")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # Valid CSRF token succeeds
        req_ok = urllib.request.Request(
            f"{base}/api/scan-scam",
            data=json.dumps({"text": "SBI KYC blocked: http://sbi-kyc.xyz/login"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Astraos-Token": token},
            method="POST",
        )
        resp = json.loads(urllib.request.urlopen(req_ok, timeout=5).read().decode("utf-8"))
        assert resp["verdict"] == "BLOCK"
    finally:
        server.shutdown()
        server.server_close()
