"""Turn scan results into findings and a 0-100 post-quantum readiness score."""

from __future__ import annotations

WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _finding(fid: str, severity: str, title: str, detail: str, fix: str) -> dict:
    return {"id": fid, "severity": severity, "title": title, "detail": detail, "recommendation": fix}


def exposure_years(data_lifetime_years: float | None, crqc_years: float, migration_years: float) -> bool:
    """Mosca's inequality: data lifetime + migration time > time until a quantum
    computer breaks the crypto means the data is already at risk."""
    return data_lifetime_years is not None and data_lifetime_years + migration_years > crqc_years


def cert_findings(cert: dict, profile: str = "public") -> list[dict]:
    out: list[dict] = []
    pk = cert["public_key"]
    where = cert.get("file") or "server certificate"
    if cert["days_until_expiry"] < 0:
        out.append(
            _finding(
                "CERT-EXPIRED",
                "critical",
                "Certificate expired",
                f"{where} expired {-cert['days_until_expiry']} days ago.",
                "Renew now.",
            )
        )
    elif cert["days_until_expiry"] < 30:
        out.append(
            _finding(
                "CERT-EXPIRING",
                "medium",
                "Certificate expires soon",
                f"{where} expires in {cert['days_until_expiry']} days.",
                "Automate renewal (ACME).",
            )
        )
    if pk["algorithm"] == "RSA" and (pk["size_bits"] or 0) < 2048:
        out.append(
            _finding(
                "CERT-RSA-WEAK",
                "critical",
                "RSA key below 2048 bits",
                f"{where}: {pk['label']} is weak even against classical attackers.",
                "Reissue with ECDSA P-256 or RSA-3072+, then plan PQ migration.",
            )
        )
    if cert["quantum_status"] == "vulnerable" or cert["signature_quantum_status"] == "vulnerable":
        sev = "low" if profile == "public" else "medium"
        note = (
            " No browser-trusted PQ certificates exist for public sites yet; track CA/B Forum "
            "and browser root-program announcements."
            if profile == "public"
            else " Internal PKI can adopt ML-DSA or hybrid certificates now."
        )
        out.append(
            _finding(
                "CERT-QUANTUM-VULNERABLE",
                sev,
                "Quantum-vulnerable certificate",
                f"{where}: {pk['label']} with {cert['signature_algorithm']} falls to Shor's algorithm.{note}",
                "Inventory it, keep lifetimes short, and plan ML-DSA/hybrid migration "
                "(NIST IR 8547: deprecate 2030, disallow 2035).",
            )
        )
    return out


def tls_findings(
    r: dict,
    profile: str = "public",
    data_lifetime_years: float | None = None,
    crqc_years: float = 10,
    migration_years: float = 5,
) -> list[dict]:
    if not r["reachable"]:
        return [_finding("UNREACHABLE", "info", "Endpoint unreachable", r.get("error") or "", "")]
    out: list[dict] = []
    at_risk = exposure_years(data_lifetime_years, crqc_years, migration_years)
    kex = {k["group"]: k["status"] for k in r["kex"]}
    if r["tls13"] is False:
        out.append(
            _finding(
                "TLS13-MISSING",
                "high",
                "TLS 1.3 not supported",
                "PQ key exchange is only available in TLS 1.3.",
                "Enable TLS 1.3 on the server or load balancer.",
            )
        )
    if r["legacy_protocols"]:
        out.append(
            _finding(
                "TLS-LEGACY",
                "high",
                "Legacy TLS versions accepted",
                ", ".join(r["legacy_protocols"]) + " accepted.",
                "Disable TLS 1.0/1.1; require TLS 1.2+ (prefer 1.3 only).",
            )
        )
    unanswered = [k["group"] for k in r["kex"] if k["status"] == "error" and k["kind"] in {"hybrid-pq", "pq"}]
    if not r["pq_kex_supported"] and unanswered:
        out.append(
            _finding(
                "PQ-KEX-INCONCLUSIVE",
                "info",
                "Post-quantum key exchange could not be determined",
                f"Inconclusive probes: {', '.join(unanswered)}.",
                "Re-run with a longer --timeout; check for middleboxes that drop unknown groups.",
            )
        )
    elif not r["pq_kex_supported"]:
        legacy_only = kex.get("X25519Kyber768Draft00") == "supported"
        sev = "medium" if legacy_only else "high"
        if at_risk:
            sev = "critical"
        detail = (
            "Only the obsolete Kyber draft group is offered."
            if legacy_only
            else "No ML-KEM hybrid group accepted: recorded traffic can be decrypted later "
            "(harvest-now, decrypt-later)."
        )
        if at_risk:
            detail += (
                f" Data lifetime {data_lifetime_years}y + migration {migration_years}y "
                f"exceeds the {crqc_years}y quantum horizon (Mosca)."
            )
        incon = [g for g, s in kex.items() if s == "error"]
        if incon:
            detail += f" Inconclusive probes: {', '.join(incon)}."
        out.append(
            _finding(
                "PQ-KEX-MISSING",
                sev,
                "No post-quantum key exchange",
                detail,
                "Upgrade to OpenSSL 3.5+ (or enable the PQ TLS policy on your CDN/LB) and enable X25519MLKEM768.",
            )
        )
    elif "X25519MLKEM768" not in r["pq_kex_groups"]:
        out.append(
            _finding(
                "PQ-KEX-NONSTANDARD",
                "low",
                "X25519MLKEM768 not offered",
                f"Supported PQ groups: {', '.join(r['pq_kex_groups'])}.",
                "Offer X25519MLKEM768, the group browsers use.",
            )
        )
    bits = (r["negotiated"] or {}).get("cipher_bits") or 0
    if 0 < bits < 256:
        out.append(
            _finding(
                "SYM-AES128",
                "info",
                "128-bit symmetric cipher negotiated",
                "AES-128 is still considered adequate (NIST category 1).",
                "Prefer AES-256 for long-lived or high-assurance data.",
            )
        )
    if not r.get("certificate") and (r["negotiated"] is None or r.get("error")):
        out.append(
            _finding(
                "CERT-NOT-INSPECTED",
                "info",
                "Certificate not inspected",
                r.get("error") or "No full handshake was possible with the local OpenSSL.",
                "Scan from a host with a newer OpenSSL, or check the certificate file with `pqscan certs`.",
            )
        )
    if r.get("certificate"):
        out.extend(cert_findings(r["certificate"], profile))
    return out


def score(findings: list[dict]) -> tuple[int, str]:
    value = max(0, 100 - sum(WEIGHTS[f["severity"]] for f in findings))
    grade = "A" if value >= 90 else "B" if value >= 75 else "C" if value >= 60 else "D" if value >= 40 else "F"
    return value, grade


def is_inconclusive(findings: list[dict]) -> bool:
    """True when part of the endpoint could not be assessed, so a score would overstate it."""
    return any(f["id"] in {"UNREACHABLE", "PQ-KEX-INCONCLUSIVE", "CERT-NOT-INSPECTED"} for f in findings)


def worst(findings: list[dict]) -> str:
    for sev in SEVERITY_ORDER:
        if any(f["severity"] == sev for f in findings):
            return sev
    return "none"
