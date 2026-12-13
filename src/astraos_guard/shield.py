"""Zero-dependency Cyber Shield scanners for Astraos Guard Community CLI v0.6.0.

Pure Python 3.9+ stdlib only (no external packages, no Docker):
- `scan_scam`: AntiFraud.AI offline detector for Digital Arrest, KYC phishing,
  UPI PIN-to-receive refund QR traps, malicious APK lures, and Punycode domains.
- `scan_files`: Local EICAR/SHA-256 threat hash, double-extension (`.pdf.exe`),
  high-entropy packed executable, and ransomware/dropper script scanner.
- `generate_password`: Cryptographically secure CSPRNG strong password + entropy.
"""

from __future__ import annotations

import hashlib
import math
import pathlib
import re
import secrets
import string
import time
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, urlparse

from .scanners import Finding, ScanResult

_SCAM_RULES: tuple[tuple[str, str, int, str, re.Pattern[str]], ...] = (
    (
        "SCAM-001",
        "CRITICAL",
        65,
        "Digital Arrest / Law Enforcement Impersonation",
        re.compile(
            r"(digital\s+arrest|cbi|enforcement\s+directorate|mumbai\s+police|cyber\s+crime\s+cell|trai|fedex\s+parcel|arrest\s+warrant|stay\s+on\s+video\s+call)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCAM-002",
        "CRITICAL",
        65,
        "UPI Collect / PIN-to-Receive Fraud",
        re.compile(
            r"(enter\s+(your\s+)?upi\s+pin\s+to\s+(receive|claim|get|credit)|scan\s+(this\s+)?qr\s+to\s+receive|approve\s+collect\s+request\s+for\s+refund)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCAM-003",
        "HIGH",
        45,
        "KYC / Bank Account Freeze Phishing",
        re.compile(
            r"(kyc\s+(expired|pending|suspended|update|blocked)|account\s+(will\s+be\s+)?(blocked|suspended|frozen)|yono\s+blocked|pan\s+card\s+update)",
            re.IGNORECASE,
        ),
    ),
    (
        "SCAM-004",
        "CRITICAL",
        60,
        "Remote Access Takeover Lure (AnyDesk / TeamViewer)",
        re.compile(r"(install|download|open)\s+.*(anydesk|teamviewer|quicksupport|rustdesk|ultraviewer)", re.IGNORECASE),
    ),
    (
        "SCAM-005",
        "CRITICAL",
        60,
        "Malicious Android APK Banking Trojan Lure",
        re.compile(r"\b[\w.-]+\.apk\b", re.IGNORECASE),
    ),
    (
        "SCAM-006",
        "HIGH",
        45,
        "OTP / CVV / PIN Credential Harvesting",
        re.compile(r"(share\s+(the\s+)?otp|tell\s+(me\s+)?(your\s+)?(otp|cvv|atm\s+pin|upi\s+pin))", re.IGNORECASE),
    ),
)

_BRANDS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbicard.com"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "uidai": ("uidai.gov.in",),
    "incometax": ("incometax.gov.in",),
    "paypal": ("paypal.com",),
}
_BAD_TLDS = (".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".zip", ".loan", ".buzz", ".icu")
_URL_RE = re.compile(r"(?:https?://|upi://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)

_KNOWN_SHA256 = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Standard-Antivirus-Test-File",
    "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267": "EICAR-Test-File-CRLF",
}
_DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|docx?|xlsx?|jpg|jpeg|png|txt|zip)\.(exe|scr|bat|cmd|vbs|ps1|js|hta|com|msi)$",
    re.IGNORECASE,
)
_SCRIPT_THREAT_RULES: tuple[tuple[str, str, int, str, re.Pattern[str]], ...] = (
    (
        "FILE-002",
        "CRITICAL",
        85,
        "Ransomware shadow-copy / recovery deletion command",
        re.compile(r"vssadmin(\.exe)?\s+delete\s+shadows|wbadmin\s+delete\s+catalog", re.IGNORECASE),
    ),
    (
        "FILE-003",
        "CRITICAL",
        80,
        "Windows Defender tampering command",
        re.compile(r"Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-DisableRealtimeMonitoring", re.IGNORECASE),
    ),
    (
        "FILE-004",
        "HIGH",
        65,
        "Obfuscated PowerShell or pipe-to-shell dropper",
        re.compile(r"powershell(\.exe)?\s+.*(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{20,}|curl\s+[^\n|]+\|\s*(ba)?sh", re.IGNORECASE),
    ),
)


def scan_scam(text: str, *, location: str = "<input>") -> ScanResult:
    t0 = time.perf_counter()
    norm = unicodedata.normalize("NFKC", str(text or ""))
    findings: list[Finding] = []
    risk = 0

    for rid, sev, pts, title, pat in _SCAM_RULES:
        m = pat.search(norm)
        if m:
            risk += pts
            findings.append(
                Finding(
                    rule_id=rid,
                    category="antifraud",
                    severity=sev,
                    title=title,
                    detail="Matched high-confidence cyber-fraud / social engineering pattern.",
                    location=location,
                    sample=m.group(0)[:60],
                )
            )

    urls = _URL_RE.findall(norm)
    for raw_u in urls:
        u = raw_u.rstrip(".,;:!?)\"'")
        if u.lower().startswith("upi://"):
            qs = parse_qs(urlparse(u).query)
            pa = (qs.get("pa") or [""])[0]
            pn = (qs.get("pn") or [""])[0]
            tn = (qs.get("tn") or [""])[0]
            combo = f"{pa} {pn} {tn}".lower()
            if any(w in combo for w in ("refund", "cashback", "prize", "rbi", "cbi", "police", "kyc")):
                risk += 70
                findings.append(
                    Finding(
                        rule_id="SCAM-UPI",
                        category="antifraud",
                        severity="CRITICAL",
                        title="Suspicious UPI pay URI masquerading as refund/official",
                        detail="upi://pay ALWAYS deducts money from your account — never scan/enter PIN to receive money.",
                        location=location,
                        sample=u[:70],
                    )
                )
        else:
            parsed = urlparse(u if "://" in u else "http://" + u)
            host = (parsed.hostname or "").lower()
            if "xn--" in host:
                risk += 55
                findings.append(
                    Finding(
                        rule_id="SCAM-IDN",
                        category="antifraud",
                        severity="HIGH",
                        title="Punycode / IDN Homograph Spoof URL",
                        detail=f"Hostname '{host}' uses Punycode encoding often abused for visual brand spoofing.",
                        location=location,
                        sample=host,
                    )
                )
            if any(host.endswith(t) for t in _BAD_TLDS):
                risk += 30
                findings.append(
                    Finding(
                        rule_id="SCAM-TLD",
                        category="antifraud",
                        severity="MEDIUM",
                        title="High-risk phishing TLD detected",
                        detail=f"Domain '{host}' uses a TLD heavily abused in SMS/WhatsApp phishing campaigns.",
                        location=location,
                        sample=host,
                    )
                )
            for brand, officials in _BRANDS.items():
                if brand in host and not any(host == d or host.endswith("." + d) for d in officials):
                    risk += 65
                    findings.append(
                        Finding(
                            rule_id="SCAM-BRAND",
                            category="antifraud",
                            severity="CRITICAL",
                            title=f"Phishing domain impersonating {brand.upper()}",
                            detail=f"'{host}' contains '{brand}' but is NOT an official domain ({', '.join(officials)}).",
                            location=location,
                            sample=host,
                        )
                    )
                    break

    risk = min(100, risk)
    verdict = "BLOCK" if risk >= 60 else ("WARN" if risk >= 30 else "ALLOW")
    return ScanResult(
        scanner="scan-scam",
        verdict=verdict,
        risk_score=risk,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
    )


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def scan_files(target: pathlib.Path, *, max_files: int = 400, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    t0 = time.perf_counter()
    p = pathlib.Path(target).expanduser()
    files: list[pathlib.Path] = [p] if p.is_file() else []
    if p.is_dir():
        for item in p.rglob("*"):
            if len(files) >= max_files:
                break
            if item.is_file():
                files.append(item)

    findings: list[Finding] = []
    risk = 0
    eicar_bytes = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

    for fp in files:
        try:
            if fp.stat().st_size > max_bytes:
                continue
            data = fp.read_bytes()
        except OSError:
            continue

        sha = hashlib.sha256(data).hexdigest()
        if sha in _KNOWN_SHA256 or eicar_bytes in data:
            risk = max(risk, 95)
            findings.append(
                Finding(
                    rule_id="FILE-001",
                    category="file_scanner",
                    severity="CRITICAL",
                    title=_KNOWN_SHA256.get(sha, "EICAR-Standard-Antivirus-Test-File"),
                    detail="Matched known malware / antivirus test signature (SHA-256).",
                    location=str(fp),
                    sample=sha[:24] + "...",
                )
            )
        if _DOUBLE_EXT_RE.search(fp.name):
            risk = max(risk, 75)
            findings.append(
                Finding(
                    rule_id="FILE-EXT",
                    category="file_scanner",
                    severity="HIGH",
                    title="Double-extension executable masquerade",
                    detail="Filename disguises an executable/script as a document or image.",
                    location=str(fp),
                    sample=fp.name,
                )
            )
        if fp.suffix.lower() in {".exe", ".dll", ".scr"} and len(data) >= 4096:
            ent = _shannon_entropy(data[:65536])
            if ent >= 7.4:
                risk = max(risk, 55)
                findings.append(
                    Finding(
                        rule_id="FILE-ENT",
                        category="file_scanner",
                        severity="MEDIUM",
                        title=f"High-entropy packed binary ({ent})",
                        detail="High Shannon entropy indicates packed/encrypted executable payload.",
                        location=str(fp),
                    )
                )
        if fp.suffix.lower() in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".py"} and len(data) <= 512 * 1024:
            txt = data.decode("utf-8", errors="ignore")
            for rid, sev, pts, title, pat in _SCRIPT_THREAT_RULES:
                m = pat.search(txt)
                if m:
                    risk = max(risk, pts)
                    findings.append(
                        Finding(
                            rule_id=rid,
                            category="file_scanner",
                            severity=sev,
                            title=title,
                            detail="Suspicious script pattern associated with ransomware or droppers.",
                            location=str(fp),
                            sample=m.group(0)[:60],
                        )
                    )

    verdict = "BLOCK" if risk >= 60 else ("WARN" if risk >= 30 else "ALLOW")
    return ScanResult(
        scanner="scan-files",
        verdict=verdict,
        risk_score=min(100, risk),
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
    )


def generate_password(length: int = 20, *, symbols: bool = True) -> dict[str, Any]:
    n = max(12, min(64, int(length)))
    lows, ups, digs = string.ascii_lowercase, string.ascii_uppercase, string.digits
    syms = "!@#$%^&*()-_=+[]{}:;?"
    alpha = lows + ups + digs + (syms if symbols else "")
    chars = [secrets.choice(lows), secrets.choice(ups), secrets.choice(digs)]
    if symbols:
        chars.append(secrets.choice(syms))
    while len(chars) < n:
        chars.append(secrets.choice(alpha))
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    pwd = "".join(chars)
    entropy = round(n * math.log2(len(alpha)), 1)
    return {
        "password": pwd,
        "length": n,
        "entropy_bits": entropy,
        "grade": "Post-Quantum Grade" if entropy >= 90 and n >= 16 else "Strong",
    }
