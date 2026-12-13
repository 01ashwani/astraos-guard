"""Astraos Guard — Community Edition (Apache-2.0) by Nebjet Private Limited.

Zero-dependency, 100% local AI Agent, MCP, DLP, and Post-Quantum TLS security
scanner for Windows, macOS, and Linux (no Docker required).

For the full pure-Rust NSA CNSA 2.0 (ML-DSA-87 + ML-KEM-1024) runtime kernel,
local ONNX neural detection, real-time MCP proxy interception, WASM tool
sandboxes, and Mobile PWA dashboard, see https://nebjet.com.
"""

from .scanners import (
    Finding,
    ScanResult,
    TlsAuditResult,
    audit_tls,
    redact_text,
    scan_dlp,
    scan_dlp_path,
    scan_mcp_config,
    scan_prompt,
)
from .shield import generate_password, scan_files, scan_scam

__version__ = "0.6.1"

__all__ = [
    "__version__",
    "Finding",
    "ScanResult",
    "TlsAuditResult",
    "scan_prompt",
    "scan_dlp",
    "scan_dlp_path",
    "redact_text",
    "scan_mcp_config",
    "audit_tls",
    "scan_scam",
    "scan_files",
    "generate_password",
]
