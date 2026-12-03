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
                            "snippet": line.strip()[:160],
                            "recommendation": fix,
                        }
                    )
                    if len(out) >= max_findings:
                        return out
    return out
