"""Heuristic source/config scan for quantum-vulnerable crypto usage.

Regex based, so expect false positives: it points humans at places to look.
"""

from __future__ import annotations

import re
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor"}
TEXT_EXT = {
    ".py",
    ".go",
    ".java",
    ".kt",
    ".js",
    ".ts",
    ".rb",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".cs",
    ".php",
    ".sh",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".conf",
    ".cnf",
    ".cfg",
    ".ini",
    ".tf",
    ".properties",
    ".xml",
    ".ps1",
    ".md",
    ".txt",
    "",
}

# Snippets are echoed straight to the terminal, so they are made safe first: control
# characters and ANSI escapes can spoof terminal output, and the files `code` scans
# routinely contain live secrets.
_ANSI = re.compile(r"\[[0-9;?]*[ -/]*[@-~]|[@-Z\\-_]")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_MASK = "[redacted]"

# Likely secrets: name/value assignments, well-known token formats, auth headers and
# long base64/hex blobs (pasted key material).
_ASSIGN_SECRET = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|session|credential|auth)[a-z0-9_.-]*)\b(\s*[:=]\s*)([\"']?)(\S[^\s\"']*)"
)
_KNOWN_TOKEN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})\b"
)
_AUTH_HEADER = re.compile(r"(?i)\b(authorization\s*[:=]\s*(?:bearer|basic)\s+)(\S+)")
_BLOB = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])"
    r"|(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])"
)


def mask_secrets(text: str) -> str:
    """Replace likely secrets in a line with a fixed mask."""
    text = _KNOWN_TOKEN.sub(_MASK, text)
    text = _AUTH_HEADER.sub(lambda m: m.group(1) + _MASK, text)
    text = _ASSIGN_SECRET.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + _MASK, text)
    return _BLOB.sub(_MASK, text)


def sanitize_snippet(text: str, limit: int = 160) -> str:
    """Make one source line safe to print: no escapes, no secrets, bounded length."""
    text = _ANSI.sub("", text)
    text = _CONTROL.sub(lambda m: f"<{ord(m.group(0)):02x}>", text)
    return mask_secrets(text).strip()[:limit]


# (id, severity, regex, description, recommendation)
RULES = [
    (
        "RSA-KEYGEN",
        "medium",
        r"genrsa|rsa:\s*\d{3,4}\b|RSA\.generate|rsa\.generate_private_key|"
        r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|rsa\.GenerateKey|RSA\.create|NewRSA",
        "RSA key generation",
        "Wrap key generation behind a crypto-agility layer; plan ML-KEM/ML-DSA.",
    ),
    (
        "ECC-USAGE",
        "medium",
        r"secp256r1|secp384r1|prime256v1|P-256|P-384|ec\.generate_private_key|ecdsa|ECDH\b|ecdh",
        "Elliptic-curve crypto",
        "Plan hybrid (ECDH+ML-KEM) or ML-DSA replacements.",
    ),
    (
        "DH-USAGE",
        "medium",
        r"dhparam|DiffieHellman|\bDHE-|dh_params",
        "Finite-field Diffie-Hellman",
        "Replace with hybrid ML-KEM key exchange.",
    ),
    (
        "SSH-RSA",
        "medium",
        r"ssh-rsa|rsa-sha2-",
        "RSA SSH keys/algorithms",
        "Move to ed25519 now; adopt mlkem768x25519 key exchange.",
    ),
    (
        "TLS-OLD-PROTO",
        "high",
        r"TLSv1(\.0|\.1)\b|SSLv3|ssl_protocols[^;\n]*TLSv1(?![.\w])|PROTOCOL_TLSv1(_1)?\b",
        "Legacy TLS/SSL protocol",
        "Require TLS 1.2+, prefer 1.3.",
    ),
    (
        "WEAK-HASH-CIPHER",
        "high",
        r"\bMD5\b|\bSHA-?1\b|\b3DES\b|\bRC4\b|DES-CBC",
        "Broken hash or cipher",
        "Use SHA-256+/AES-256-GCM.",
    ),
    (
        "SYM-AES128",
        "low",
        r"AES-?128|aes128|AES_128",
        "AES-128 (adequate, AES-256 preferred for long-lived data)",
        "Prefer AES-256.",
    ),
    (
        "TLS-GROUPS-CONFIG",
        "info",
        r"ssl_ecdh_curve|SSLOpenSSLConfCmd.*Groups|\bcurves\s*=|supported_groups|Curves:",
        "TLS group configuration",
        "Add X25519MLKEM768 here (OpenSSL 3.5+ / PQ-enabled build).",
    ),
]
COMPILED = [(i, s, re.compile(p, re.IGNORECASE), d, f) for i, s, p, d, f in RULES]


def scan_code(root: str | Path, max_findings: int = 2000) -> list[dict]:
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"path not found: {root}")
    files = [root] if root.is_file() else root.rglob("*")
    out: list[dict] = []
    for path in files:
        # Only directories inside the scan root count: the root may itself live under e.g. "build".
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
            continue
        if path.suffix.lower() not in TEXT_EXT or path.stat().st_size > 1_000_000:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            if len(line) > 500:
                continue
            for rid, sev, rx, desc, fix in COMPILED:
                if rx.search(line):
                    out.append(
                        {
                            "id": rid,
                            "severity": sev,
                            "file": str(path),
                            "line": n,
                            "title": desc,
                            "snippet": sanitize_snippet(line),
                            "redacted": mask_secrets(line.strip()) != line.strip(),
                            "recommendation": fix,
                        }
                    )
                    if len(out) >= max_findings:
                        return out
    return out
