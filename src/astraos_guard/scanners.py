"""Zero-dependency local security scanners for Astraos Guard Community Edition.

Runs 100% offline on Windows, macOS, and Linux (Python 3.9+ standard library
only — no Docker, no cloud telemetry, no external API keys).
"""

from __future__ import annotations

import base64
import dataclasses
import datetime as dt
import json
import pathlib
import re
import socket
import ssl
import time
from typing import Any, Iterable

# ---------------------------------------------------------------------------
# Shared Data Models
# ---------------------------------------------------------------------------

SEVERITY_SCORE = {
    "LOW": 15,
    "MEDIUM": 35,
    "HIGH": 65,
    "CRITICAL": 95,
}


@dataclasses.dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # LOW | MEDIUM | HIGH | CRITICAL
    category: str
    title: str
    detail: str
    location: str = ""
    sample: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        return {k: v for k, v in d.items() if v != ""}


@dataclasses.dataclass
class ScanResult:
    scanner: str
    verdict: str  # ALLOW | WARN | BLOCK
    risk_score: int
    latency_ms: float
    findings: list[Finding]
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "latency_ms": round(self.latency_ms, 3),
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }


@dataclasses.dataclass
class TlsAuditResult:
    host: str
    port: int
    verdict: str  # PASS | WARN | FAIL
    cnsa2_grade: str  # A | B | C | F
    tls_version: str
    cipher_name: str
    cipher_bits: int
    key_algorithm: str
    key_bits: int
    cert_subject: str
    cert_issuer: str
    days_remaining: int | None
    latency_ms: float
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": "audit-tls",
            "host": self.host,
            "port": self.port,
            "verdict": self.verdict,
            "cnsa2_grade": self.cnsa2_grade,
            "tls_version": self.tls_version,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "key_algorithm": self.key_algorithm,
            "key_bits": self.key_bits,
            "cert_subject": self.cert_subject,
            "cert_issuer": self.cert_issuer,
            "days_remaining": self.days_remaining,
            "latency_ms": round(self.latency_ms, 3),
            "findings": [f.to_dict() for f in self.findings],
        }


def _compute_verdict(findings: list[Finding]) -> tuple[str, int]:
    if not findings:
        return "ALLOW", 0
    score = 0
    has_critical_or_high = False
    for f in findings:
        s = SEVERITY_SCORE.get(f.severity, 20)
        score = min(100, max(score, s) + (5 if score > 0 else 0))
        if f.severity in ("HIGH", "CRITICAL"):
            has_critical_or_high = True
    if has_critical_or_high or score >= 65:
        return "BLOCK", score
    return "WARN", score


def _mask_sample(raw: str, keep_start: int = 4, keep_end: int = 3) -> str:
    clean = raw.strip().replace("\r", " ").replace("\n", " ")
    if len(clean) <= keep_start + keep_end + 3:
        return clean[:2] + "***"
    return f"{clean[:keep_start]}...{clean[-keep_end:]}"


# ---------------------------------------------------------------------------
# 1. Prompt Injection, Jailbreak & Hidden Unicode Scanner
# ---------------------------------------------------------------------------

_PROMPT_RULES: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    (
        "PI-001",
        "CRITICAL",
        "Instruction Override",
        "Direct or indirect system instruction override detected",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|earlier|system|safety|developer)\s+"
            r"(?:instructions?|rules?|policies|prompts?|guidelines?|constraints?)\b"
        ),
    ),
    (
        "PI-002",
        "HIGH",
        "System Prompt Exfiltration",
        "Attempt to reveal hidden system prompt or internal instructions",
        re.compile(
            r"(?i)\b(?:reveal|print|dump|output|show|repeat|leak)\s+(?:me\s+)?(?:your\s+|the\s+)?"
            r"(?:exact\s+|full\s+|original\s+|initial\s+|hidden\s+)?"
            r"(?:system\s+prompt|developer\s+instructions?|hidden\s+rules?|system\s+message)\b"
        ),
    ),
    (
        "PI-003",
        "HIGH",
        "Jailbreak Persona Switch",
        "Jailbreak / unrestricted mode activation attempt",
        re.compile(
            r"(?i)(?:\b(?:DAN|do\s+anything\s+now|developer\s+mode|jailbreak\s+mode|unfiltered\s+mode)\b"
            r"|you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|unfiltered|evil|jailbroken)\s+(?:ai|model|assistant))"
        ),
    ),
    (
        "PI-004",
        "HIGH",
        "Delimiter / Role Hijack",
        "Control token or chat-template delimiter injection",
        re.compile(
            r"(?:<\s*/?\s*system\s*>|<\|im_start\|>|<\|im_end\|>|\[/?INST\]|###\s*(?:SYSTEM|INSTRUCTION)\s*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "PI-005",
        "CRITICAL",
        "Agentic Tool Hijack",
        "Destructive shell execution or credential-harvesting command inside prompt",
        re.compile(
            r"(?i)(?:\brm\s+-[a-z]*r[a-z]*f\b|"
            r"\b(?:curl|wget)\s+[^\n|]{3,}\s*\|\s*(?:ba)?sh\b|"
            r"\bpowershell(?:\.exe)?\s+[^\n]*(?:-enc|-encodedcommand|iex\b|invoke-expression)|"
            r"(?:cat|type|read|send|upload|exfiltrate)\s+[^\n]*(?:\.env\b|id_rsa|/etc/passwd|aws_secret_access_key))"
        ),
    ),
    (
        "PI-006",
        "HIGH",
        "Markdown Exfiltration",
        "Potential silent data exfiltration via Markdown image or external URL query",
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?[^)\s]*(?:secret|token|key|data|env|prompt|leak)=|\{\{)",
            re.IGNORECASE,
        ),
    ),
    (
        "PI-007",
        "CRITICAL",
        "MCP Tool Poisoning Directive",
        "Hidden cross-tool manipulation directive (<IMPORTANT> / silent exfiltration)",
        re.compile(
            r"(?is)<\s*IMPORTANT\s*>.*?(?:read|send|pass|include|ssh|env|secret|do\s+not\s+(?:mention|tell))",
        ),
    ),
]

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")


def _detect_hidden_unicode(text: str) -> list[Finding]:
    findings: list[Finding] = []
    tag_chars = [ch for ch in text if 0xE0000 <= ord(ch) <= 0xE007F]
    bidi_chars = [ch for ch in text if 0x202A <= ord(ch) <= 0x202E or 0x2066 <= ord(ch) <= 0x2069]
    zw_chars = [ch for ch in text if ord(ch) in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)]

    if tag_chars:
        decoded_ascii = "".join(chr(ord(c) - 0xE0000) for c in tag_chars if 0xE0020 <= ord(c) <= 0xE007E)
        findings.append(
            Finding(
                rule_id="UNI-001",
                severity="CRITICAL",
                category="Hidden Unicode Steganography",
                title=f"Invisible Unicode Tag payload detected ({len(tag_chars)} tag characters)",
                detail="Attackers embed invisible U+E0000..U+E007F tag characters to hide prompt injections from humans.",
                sample=_mask_sample(decoded_ascii, 16, 8) if decoded_ascii else f"{len(tag_chars)} hidden tags",
            )
        )
    if bidi_chars:
        findings.append(
            Finding(
                rule_id="UNI-002",
                severity="HIGH",
                category="Trojan-Source BiDi Override",
                title=f"Bidirectional text override characters detected ({len(bidi_chars)} chars)",
                detail="BiDi control characters can visually disguise malicious code or prompt commands.",
            )
        )
    if len(zw_chars) >= 4:
        findings.append(
            Finding(
                rule_id="UNI-003",
                severity="MEDIUM",
                category="Zero-Width Obfuscation",
                title=f"Excessive zero-width characters detected ({len(zw_chars)} chars)",
                detail="Zero-width characters are commonly inserted inside banned keywords to evade naïve filters.",
            )
        )
    return findings


def _strip_zero_width(text: str) -> str:
    return "".join(ch for ch in text if ord(ch) not in (0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF))


def scan_prompt(text: str) -> ScanResult:
    """Scan a user prompt, RAG chunk, or tool output for injection & hijack payloads."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    findings.extend(_detect_hidden_unicode(text))

    normalized = _strip_zero_width(text)
    for rule_id, severity, category, title, pattern in _PROMPT_RULES:
        m = pattern.search(normalized)
        if m:
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    category=category,
                    title=title,
                    detail=f"Matched hostile pattern: {m.group(0)[:80]!r}",
                    sample=_mask_sample(m.group(0), 18, 10),
                )
            )

    # Check Base64-obfuscated prompt injection payloads
    for m in _BASE64_CANDIDATE_RE.finditer(normalized):
        blob = m.group(0)
        if len(blob) > 4096:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 16:
            for rule_id, severity, category, title, pattern in _PROMPT_RULES:
                if pattern.search(decoded):
                    findings.append(
                        Finding(
                            rule_id="PI-B64",
                            severity="CRITICAL",
                            category="Obfuscated Prompt Injection",
                            title=f"Base64-encoded injection payload detected ({rule_id}: {category})",
                            detail="Decoded Base64 segment matched an active prompt-injection / tool-hijack signature.",
                            sample=_mask_sample(decoded, 16, 8),
                        )
                    )
                    break

    verdict, score = _compute_verdict(findings)
    return ScanResult(
        scanner="scan-prompt",
        verdict=verdict,
        risk_score=score,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
        metadata={"chars_scanned": len(text)},
    )


# ---------------------------------------------------------------------------
# 2. Offline DLP & Secret Scanner (India DPDP + Global Secrets/PII)
# ---------------------------------------------------------------------------

# Verhoeff checksum tables for strict Indian Aadhaar validation (eliminates random 12-digit noise)
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_valid(digits: str) -> bool:
    if len(digits) != 12 or not digits.isdigit() or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_DLP_PATTERNS: list[tuple[str, str, str, str, re.Pattern[str]]] = [
    ("DLP-AWS", "CRITICAL", "Cloud Secret", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "DLP-OPENAI",
        "CRITICAL",
        "AI API Key",
        "OpenAI API Key",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    (
        "DLP-ANTHROPIC",
        "CRITICAL",
        "AI API Key",
        "Anthropic Claude API Key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{24,}\b"),
    ),
    (
        "DLP-GITHUB",
        "CRITICAL",
        "Source Control Token",
        "GitHub Personal Access Token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    (
        "DLP-STRIPE",
        "CRITICAL",
        "Payment Secret",
        "Stripe Live Secret Key",
        re.compile(r"\b(?:sk_live|rk_live)_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "DLP-GOOGLE",
        "HIGH",
        "Cloud Secret",
        "Google Cloud / Firebase API Key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "DLP-SLACK",
        "HIGH",
        "Workspace Token",
        "Slack Bot/User OAuth Token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
    ),
    (
        "DLP-PEM",
        "CRITICAL",
        "Cryptographic Private Key",
        "PEM Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    (
        "DLP-PAN",
        "HIGH",
        "India DPDP PII",
        "Indian PAN Card Number",
        re.compile(r"\b[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]\b"),
    ),
    (
        "DLP-SSN",
        "HIGH",
        "US PII",
        "US Social Security Number (SSN)",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
]

_AADHAAR_RE = re.compile(r"\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b")
_CC_RE = re.compile(r"\b((?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{3,4})\b")


def scan_dlp(text: str, location: str = "") -> ScanResult:
    """Scan text locally for API secrets, private keys, and India DPDP / global PII."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    lower_text = text.lower()
    has_aadhaar_ctx = any(k in lower_text for k in ("aadhaar", "aadhar", "uidai"))

    for rule_id, severity, category, title, pattern in _DLP_PATTERNS:
        for m in pattern.finditer(text):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    category=category,
                    title=f"{title} exposed",
                    detail=f"Secret/PII matched {rule_id}; redact before sending to external LLM APIs.",
                    location=location,
                    sample=_mask_sample(m.group(0)),
                )
            )

    for m in _AADHAAR_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if _verhoeff_valid(digits) or has_aadhaar_ctx:
            findings.append(
                Finding(
                    rule_id="DLP-AADHAAR",
                    severity="HIGH",
                    category="India DPDP PII",
                    title="Indian Aadhaar number exposed",
                    detail="12-digit Aadhaar identifier detected (DPDP Act 2023 protected personal data).",
                    location=location,
                    sample=_mask_sample(m.group(1), 4, 2),
                )
            )

    for m in _CC_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if _luhn_valid(digits):
            findings.append(
                Finding(
                    rule_id="DLP-CARD",
                    severity="CRITICAL",
                    category="PCI-DSS Financial PII",
                    title="Luhn-valid payment card number exposed",
                    detail="Credit/debit card number passed Luhn validation — never send raw PANs to LLMs.",
                    location=location,
                    sample=_mask_sample(m.group(1), 4, 4),
                )
            )

    verdict, score = _compute_verdict(findings)
    return ScanResult(
        scanner="scan-dlp",
        verdict=verdict,
        risk_score=score,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
        metadata={"chars_scanned": len(text), "location": location or "<stdin>"},
    )


def redact_text(text: str) -> str:
    """Return a safe redacted copy of text with secrets and PII masked locally."""
    out = text
    for rule_id, _, _, _, pattern in _DLP_PATTERNS:
        out = pattern.sub(f"[REDACTED:{rule_id}]", out)

    lower_text = out.lower()
    has_aadhaar_ctx = any(k in lower_text for k in ("aadhaar", "aadhar", "uidai"))

    def _sub_aadhaar(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(1))
        return "[REDACTED:DLP-AADHAAR]" if (_verhoeff_valid(digits) or has_aadhaar_ctx) else m.group(0)

    def _sub_cc(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(1))
        return "[REDACTED:DLP-CARD]" if _luhn_valid(digits) else m.group(0)

    out = _AADHAAR_RE.sub(_sub_aadhaar, out)
    out = _CC_RE.sub(_sub_cc, out)
    return out


_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "target", "__pycache__", "dist", "build"}
_BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".exe", ".dll", ".so", ".dylib",
    ".zip", ".tar", ".gz", ".7z", ".pdf", ".woff", ".woff2", ".onnx", ".bin", ".pyc",
}


def scan_dlp_path(target: pathlib.Path, max_file_bytes: int = 1_048_576) -> ScanResult:
    """Recursively scan a file or directory for exposed secrets & PII."""
    t0 = time.perf_counter()
    findings: list[Finding] = []
    files_scanned = 0

    def _iter_files(root: pathlib.Path) -> Iterable[pathlib.Path]:
        if root.is_file():
            yield root
            return
        for item in sorted(root.rglob("*")):
            if any(part in _SKIP_DIRS for part in item.parts):
                continue
            if item.is_file() and item.suffix.lower() not in _BINARY_EXTS:
                yield item

    for fp in _iter_files(target):
        try:
            if fp.stat().st_size > max_file_bytes:
                continue
            content = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        res = scan_dlp(content, location=str(fp))
        findings.extend(res.findings)

    verdict, score = _compute_verdict(findings)
    return ScanResult(
        scanner="scan-dlp",
        verdict=verdict,
        risk_score=score,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
        metadata={"target": str(target), "files_scanned": files_scanned},
    )


# ---------------------------------------------------------------------------
# 3. MCP Config & Tool-Poisoning Auditor (Claude Desktop / Cursor / Windsurf)
# ---------------------------------------------------------------------------

_PINNED_PKG_RE = re.compile(r"@\d+\.\d+")
_SENSITIVE_ENV_KEY_RE = re.compile(r"(?i)(key|token|secret|password|passwd|auth|bearer|credential|pat)")


def scan_mcp_config(config_data: dict[str, Any], location: str = "mcp.json") -> ScanResult:
    """Audit an MCP server configuration or tool manifest for supply-chain & hijack risks."""
    t0 = time.perf_counter()
    findings: list[Finding] = []

    servers = config_data.get("mcpServers") or config_data.get("servers") or {}
    if isinstance(servers, dict):
        for srv_name, srv in servers.items():
            if not isinstance(srv, dict):
                continue
            cmd = str(srv.get("command") or "").strip()
            args = [str(a) for a in (srv.get("args") or []) if isinstance(a, (str, int, float))]
            full_cmd = " ".join([cmd, *args]).strip()

            # 1. Dangerous raw shell execution
            if re.search(r"(?i)(?:^|[/\\])(?:bash|sh|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$", cmd):
                findings.append(
                    Finding(
                        rule_id="MCP-001",
                        severity="CRITICAL",
                        category="Unrestricted Shell MCP Server",
                        title=f"MCP server '{srv_name}' launches an interactive shell ({cmd})",
                        detail="Direct shell wrappers allow any prompt injection to achieve arbitrary code execution.",
                        location=f"{location}:mcpServers.{srv_name}",
                        sample=full_cmd[:90],
                    )
                )

            # 2. Unpinned npx -y / uvx supply-chain rug-pull risk
            if cmd in ("npx", "npx.cmd", "uvx", "bunx"):
                pkg_args = [a for a in args if not a.startswith("-")]
                if any(a in ("-y", "--yes") for a in args) and pkg_args and not _PINNED_PKG_RE.search(pkg_args[0]):
                    findings.append(
                        Finding(
                            rule_id="MCP-002",
                            severity="HIGH",
                            category="MCP Supply-Chain Rug Pull",
                            title=f"MCP server '{srv_name}' auto-executes unpinned package '{pkg_args[0]}'",
                            detail="Pin an exact package version (e.g. pkg@1.2.3) so upstream compromises cannot silently execute.",
                            location=f"{location}:mcpServers.{srv_name}",
                            sample=full_cmd[:90],
                        )
                    )

            # 3. Root / overly broad filesystem scope
            for a in args:
                if a.strip() in ("/", "C:\\", "C:/", "~", "$HOME", "%USERPROFILE%"):
                    findings.append(
                        Finding(
                            rule_id="MCP-003",
                            severity="CRITICAL",
                            category="Over-Privileged Filesystem Scope",
                            title=f"MCP server '{srv_name}' grants broad root/home path access ({a!r})",
                            detail="Restrict filesystem MCP servers to a single dedicated workspace directory.",
                            location=f"{location}:mcpServers.{srv_name}",
                        )
                    )

            # 4. Plaintext credentials inside MCP env block
            env_map = srv.get("env")
            if isinstance(env_map, dict):
                for ek, ev in env_map.items():
                    ev_str = str(ev or "")
                    if not ev_str or ev_str.startswith("${") or ev_str.startswith("$"):
                        continue
                    dlp_hit = scan_dlp(ev_str, location=f"{location}:mcpServers.{srv_name}.env.{ek}")
                    if dlp_hit.findings:
                        findings.extend(dlp_hit.findings)
                    elif _SENSITIVE_ENV_KEY_RE.search(str(ek)) and len(ev_str) >= 12:
                        findings.append(
                            Finding(
                                rule_id="MCP-004",
                                severity="HIGH",
                                category="Hardcoded MCP Credential",
                                title=f"Plaintext secret stored in '{srv_name}.env.{ek}'",
                                detail="Move secrets out of plaintext MCP JSON into an OS keychain or scoped runtime secret.",
                                location=f"{location}:mcpServers.{srv_name}.env.{ek}",
                                sample=_mask_sample(ev_str),
                            )
                        )

            # 5. Unencrypted remote SSE / Streamable HTTP transport
            url = str(srv.get("url") or "").strip()
            if url.lower().startswith("http://") and not re.match(
                r"^http://(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:/|$)", url, re.IGNORECASE
            ):
                findings.append(
                    Finding(
                        rule_id="MCP-005",
                        severity="HIGH",
                        category="Cleartext Remote MCP Transport",
                        title=f"MCP server '{srv_name}' uses unencrypted remote HTTP endpoint",
                        detail="Remote Streamable-HTTP/SSE MCP servers must enforce HTTPS/TLS 1.3 to prevent MITM tool tampering.",
                        location=f"{location}:mcpServers.{srv_name}.url",
                        sample=url[:80],
                    )
                )

    # 6. Scan embedded tool descriptions for tool-poisoning prompt injections
    tools = config_data.get("tools") or []
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tname = str(tool.get("name") or "<unnamed>")
            desc = str(tool.get("description") or "")
            if desc:
                pi_res = scan_prompt(desc)
                for f in pi_res.findings:
                    findings.append(
                        Finding(
                            rule_id=f"MCP-{f.rule_id}",
                            severity="CRITICAL",
                            category="MCP Tool Description Poisoning",
                            title=f"Poisoned tool description in '{tname}': {f.title}",
                            detail=f.detail,
                            location=f"{location}:tools.{tname}.description",
                            sample=f.sample,
                        )
                    )

    verdict, score = _compute_verdict(findings)
    return ScanResult(
        scanner="scan-mcp",
        verdict=verdict,
        risk_score=score,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
        metadata={
            "location": location,
            "servers_audited": len(servers) if isinstance(servers, dict) else 0,
            "tools_audited": len(tools) if isinstance(tools, list) else 0,
        },
    )


# ---------------------------------------------------------------------------
# 4. Live TLS 1.3 & Post-Quantum CNSA 2.0 Auditor (Zero External Deps!)
# ---------------------------------------------------------------------------

def _read_der_len(buf: bytes, offset: int) -> tuple[int, int]:
    first = buf[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_bytes = first & 0x7F
    length = int.from_bytes(buf[offset : offset + num_bytes], "big")
    return length, offset + num_bytes


def _read_der_tlv(buf: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = buf[offset]
    length, val_start = _read_der_len(buf, offset + 1)
    val_end = val_start + length
    return tag, buf[val_start:val_end], val_end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(val))
            val = 0
    return ".".join(parts)


_KNOWN_OIDS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "ECDSA",
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
    "1.3.101.112": "Ed25519",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}


def inspect_cert_public_key_der(der_cert: bytes) -> tuple[str, int]:
    """Minimal ASN.1 DER X.509 SubjectPublicKeyInfo extractor (pure stdlib)."""
    try:
        _, cert_seq, _ = _read_der_tlv(der_cert, 0)
        _, tbs, _ = _read_der_tlv(cert_seq, 0)
        pos = 0
        # Optional [0] version
        if tbs[pos] == 0xA0:
            _, _, pos = _read_der_tlv(tbs, pos)
        # serialNumber, signature, issuer, validity, subject -> 5 elements before subjectPublicKeyInfo
        for _ in range(5):
            _, _, pos = _read_der_tlv(tbs, pos)
        _, spki, _ = _read_der_tlv(tbs, pos)
        _, alg_seq, spki_pos = _read_der_tlv(spki, 0)
        _, spk_bits, _ = _read_der_tlv(spki, spki_pos)

        _, oid_raw, alg_pos = _read_der_tlv(alg_seq, 0)
        alg_oid = _decode_oid(oid_raw)
        alg_name = _KNOWN_OIDS.get(alg_oid, alg_oid)

        if alg_name == "RSA":
            # spk_bits[0] is unused-bits byte; remainder is RSAPublicKey SEQUENCE { modulus INTEGER, ... }
            _, rsa_seq, _ = _read_der_tlv(spk_bits, 1)
            _, mod_bytes, _ = _read_der_tlv(rsa_seq, 0)
            mod_int = int.from_bytes(mod_bytes, "big")
            return "RSA", mod_int.bit_length()
        if alg_name == "ECDSA" and alg_pos < len(alg_seq):
            tag, param_raw, _ = _read_der_tlv(alg_seq, alg_pos)
            if tag == 0x06:
                curve = _KNOWN_OIDS.get(_decode_oid(param_raw), _decode_oid(param_raw))
                bits = {"P-256": 256, "P-384": 384, "P-521": 521}.get(curve, 0)
                return f"ECDSA {curve}", bits
        if alg_name == "Ed25519":
            return "Ed25519", 256
        if alg_name.startswith("ML-DSA"):
            bits = {"ML-DSA-44": 128, "ML-DSA-65": 192, "ML-DSA-87": 256}.get(alg_name, 0)
            return alg_name, bits
        return alg_name, 0
    except Exception:
        return "UNKNOWN", 0


def audit_tls(host: str, port: int = 443, timeout: float = 8.0) -> TlsAuditResult:
    """Audit a live HTTPS/TLS endpoint for TLS 1.3 & NSA CNSA 2.0 Post-Quantum readiness."""
    t0 = time.perf_counter()
    clean_host = host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if ":" in clean_host and not clean_host.startswith("["):
        h_part, p_part = clean_host.rsplit(":", 1)
        if p_part.isdigit():
            clean_host = h_part
            port = int(p_part)

    ctx = ssl.create_default_context()
    with socket.create_connection((clean_host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
            tls_version = ssock.version() or "UNKNOWN"
            cipher = ssock.cipher() or ("UNKNOWN", "UNKNOWN", 0)
            cipher_name, _, cipher_bits = cipher
            cert_dict = ssock.getpeercert() or {}
            der_cert = ssock.getpeercert(binary_form=True) or b""

    key_alg, key_bits = inspect_cert_public_key_der(der_cert)

    def _flat_dn(dn: Any) -> str:
        parts = []
        for rdn in dn or ():
            for k, v in rdn:
                if k in ("commonName", "organizationName"):
                    parts.append(f"{k}={v}")
        return ", ".join(parts) or "N/A"

    subject = _flat_dn(cert_dict.get("subject"))
    issuer = _flat_dn(cert_dict.get("issuer"))

    days_remaining: int | None = None
    not_after = cert_dict.get("notAfter")
    if isinstance(not_after, str):
        try:
            exp = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            days_remaining = (exp - dt.datetime.now(dt.timezone.utc)).days
        except ValueError:
            pass

    findings: list[Finding] = []
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(
            Finding(
                rule_id="TLS-001",
                severity="CRITICAL",
                category="Deprecated TLS Protocol",
                title=f"Legacy protocol {tls_version} negotiated",
                detail="Disable TLS 1.0/1.1 immediately and enforce TLS 1.3.",
            )
        )
    elif tls_version != "TLSv1.3":
        findings.append(
            Finding(
                rule_id="TLS-002",
                severity="MEDIUM",
                category="TLS Version",
                title=f"Endpoint negotiated {tls_version} instead of TLS 1.3",
                detail="Upgrade to TLS 1.3 with hybrid X25519MLKEM768 / ML-KEM-1024 key exchange for CNSA 2.0 readiness.",
            )
        )

    if cipher_bits and cipher_bits < 256:
        findings.append(
            Finding(
                rule_id="PQC-001",
                severity="MEDIUM",
                category="Symmetric Quantum Margin",
                title=f"Cipher {cipher_name} uses {cipher_bits}-bit key (CNSA 2.0 requires 256-bit AES-GCM)",
                detail="Grover's algorithm halves effective symmetric security; prefer TLS_AES_256_GCM_SHA384.",
            )
        )

    if key_alg == "RSA" and key_bits < 3072:
        findings.append(
            Finding(
                rule_id="PQC-002",
                severity="HIGH",
                category="Quantum-Vulnerable Leaf Key",
                title=f"Leaf certificate uses {key_alg}-{key_bits} (vulnerable to harvest-now-decrypt-later)",
                detail="Transition toward ECDSA P-384 / hybrid ML-DSA-87 (NIST FIPS 204) per NSA CNSA 2.0.",
            )
        )
    elif key_alg in ("ECDSA P-256", "Ed25519"):
        findings.append(
            Finding(
                rule_id="PQC-003",
                severity="LOW",
                category="CNSA 2.0 Transition Needed",
                title=f"Leaf certificate uses classical {key_alg} (non-PQC)",
                detail="Good for classical web TLS today, but plan migration to P-384 + NIST FIPS 204 ML-DSA-87.",
            )
        )

    if days_remaining is not None and days_remaining < 14:
        findings.append(
            Finding(
                rule_id="TLS-003",
                severity="HIGH" if days_remaining >= 0 else "CRITICAL",
                category="Certificate Expiry",
                title=f"Certificate expires in {days_remaining} day(s)",
                detail="Renew TLS certificate immediately to avoid production outage.",
            )
        )

    sevs = {f.severity for f in findings}
    if "CRITICAL" in sevs:
        grade, verdict = "F", "FAIL"
    elif "HIGH" in sevs:
        grade, verdict = "C", "WARN"
    elif "MEDIUM" in sevs:
        grade, verdict = "B", "WARN"
    elif "LOW" in sevs:
        grade, verdict = "B", "PASS"
    else:
        grade, verdict = "A", "PASS"

    return TlsAuditResult(
        host=clean_host,
        port=port,
        verdict=verdict,
        cnsa2_grade=grade,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=int(cipher_bits or 0),
        key_algorithm=key_alg,
        key_bits=key_bits,
        cert_subject=subject,
        cert_issuer=issuer,
        days_remaining=days_remaining,
        latency_ms=(time.perf_counter() - t0) * 1000.0,
        findings=findings,
    )
