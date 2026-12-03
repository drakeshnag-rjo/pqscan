"""X.509 certificate analysis: algorithm, key size, quantum status, expiry."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

NIST_SIG_ARC = "2.16.840.1.101.3.4.3."
ML_DSA = {"17": "ML-DSA-44", "18": "ML-DSA-65", "19": "ML-DSA-87"}
CERT_EXTENSIONS = {".pem", ".crt", ".cer", ".cert", ".der"}


def pq_name_for_oid(oid: str) -> str | None:
    if not oid.startswith(NIST_SIG_ARC):
        return None
    last = oid[len(NIST_SIG_ARC) :]
    if last in ML_DSA:
        return ML_DSA[last]
    if last.isdigit() and 20 <= int(last) <= 31:
        return "SLH-DSA"
    return None


def _public_key_info(cert: x509.Certificate) -> tuple[str, int | None, str]:
    """Return (algorithm, size_bits, label)."""
    # Check the OID first: newer cryptography loads ML-DSA keys, older versions cannot.
    pq_name = pq_name_for_oid(cert.public_key_algorithm_oid.dotted_string)
    if pq_name:
        return pq_name, None, pq_name
    try:
        pk = cert.public_key()
    except Exception:  # unsupported key type
        oid = cert.public_key_algorithm_oid.dotted_string
        return oid, None, oid
    if isinstance(pk, rsa.RSAPublicKey):
        return "RSA", pk.key_size, f"RSA-{pk.key_size}"
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return "ECDSA", pk.key_size, f"ECDSA-{pk.curve.name}"
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, "Ed25519"
    if isinstance(pk, ed448.Ed448PublicKey):
        return "Ed448", 448, "Ed448"
    if isinstance(pk, dsa.DSAPublicKey):
        return "DSA", pk.key_size, f"DSA-{pk.key_size}"
    return type(pk).__name__, None, type(pk).__name__


def quantum_status(algorithm: str) -> str:
    if algorithm in {"RSA", "ECDSA", "Ed25519", "Ed448", "DSA"}:
        return "vulnerable"
    if algorithm.startswith(("ML-DSA", "SLH-DSA", "FN-DSA")):
        return "pq-safe"
    return "unknown"


def _sig_status(oid: str, name: str) -> str:
    if pq_name_for_oid(oid):
        return "pq-safe"
    lowered = name.lower()
    if any(k in lowered for k in ("rsa", "ecdsa", "ed25519", "ed448", "dsa")):
        return "vulnerable"
    return "unknown"


def describe_cert(cert: x509.Certificate) -> dict:
    algorithm, size, label = _public_key_info(cert)
    sig_oid = cert.signature_algorithm_oid
    sig_name = pq_name_for_oid(sig_oid.dotted_string) or getattr(sig_oid, "_name", sig_oid.dotted_string)
    not_after = cert.not_valid_after_utc
    days_left = (not_after - dt.datetime.now(dt.timezone.utc)).days
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "self_signed": cert.subject == cert.issuer,
        "sans": sans[:20],
        "public_key": {"algorithm": algorithm, "size_bits": size, "label": label},
        "signature_algorithm": sig_name,
        "signature_quantum_status": _sig_status(sig_oid.dotted_string, str(sig_name)),
        "quantum_status": quantum_status(algorithm),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": not_after.isoformat(),
        "days_until_expiry": days_left,
        "serial": format(cert.serial_number, "x"),
    }


def describe_der(der: bytes) -> dict:
    return describe_cert(x509.load_der_x509_certificate(der))


def load_certs(data: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def scan_cert_files(root: str | Path) -> list[dict]:
    """Walk a path and describe every X.509 certificate found."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"path not found: {root}")
    files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file())
    results: list[dict] = []
    for path in files:
        if path.suffix.lower() not in CERT_EXTENSIONS or path.stat().st_size > 2_000_000:
            continue
        try:
            for cert in load_certs(path.read_bytes()):
                info = describe_cert(cert)
                info["file"] = str(path)
                results.append(info)
        except Exception as exc:  # not a certificate (key file, junk): skip quietly
            results.append({"file": str(path), "error": f"{type(exc).__name__}: {exc}"})
    return results
