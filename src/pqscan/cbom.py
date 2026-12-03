"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) output."""

from __future__ import annotations

import datetime as dt
import uuid

from . import __version__

KEX_ALGOS = {
    "X25519MLKEM768": ("kem", "X25519+ML-KEM-768", 3),
    "SecP256r1MLKEM768": ("kem", "P-256+ML-KEM-768", 3),
    "SecP384r1MLKEM1024": ("kem", "P-384+ML-KEM-1024", 5),
    "MLKEM768": ("kem", "ML-KEM-768", 3),
    "X25519Kyber768Draft00": ("kem", "X25519+Kyber768-draft00", 3),
    "x25519": ("key-agree", "X25519", 0),
    "secp256r1": ("key-agree", "P-256", 0),
}


def _algo(ref: str, name: str, primitive: str, param: str | None, level: int | None) -> dict:
    props: dict = {"primitive": primitive}
    if param:
        props["parameterSetIdentifier"] = param
    if level is not None:
        props["nistQuantumSecurityLevel"] = level
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
    }


def _cert_components(cert: dict, ref_prefix: str, comps: dict) -> str:
    pk = cert["public_key"]
    pk_ref = f"algo:{pk['label']}"
    sig_ref = f"algo:{cert['signature_algorithm']}"
    level = 0 if cert["quantum_status"] == "vulnerable" else None
    comps.setdefault(pk_ref, _algo(pk_ref, pk["label"], "signature", pk["label"], level))
    sig_level = 0 if cert["signature_quantum_status"] == "vulnerable" else None
    comps.setdefault(sig_ref, _algo(sig_ref, str(cert["signature_algorithm"]), "signature", None, sig_level))
    ref = f"cert:{ref_prefix}:{cert['serial']}"
    comps[ref] = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": cert["subject"],
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": cert["subject"],
                "issuerName": cert["issuer"],
                "notValidBefore": cert["not_before"],
                "notValidAfter": cert["not_after"],
                "signatureAlgorithmRef": sig_ref,
                "subjectPublicKeyRef": pk_ref,
                "certificateFormat": "X.509",
            },
        },
    }
    return ref


def build_cbom(tls_results: list[dict], cert_results: list[dict]) -> dict:
    comps: dict[str, dict] = {}
    for r in tls_results:
        if not r["reachable"]:
            continue
        refs = []
        for k in r["kex"]:
            if k["status"] != "supported" or k["group"] not in KEX_ALGOS:
                continue
            prim, label, level = KEX_ALGOS[k["group"]]
            ref = f"algo:{k['group']}"
            comps.setdefault(ref, _algo(ref, label, prim, k["group"], level))
            refs.append(ref)
        proto: dict = {"type": "tls"}
        if r["negotiated"]:  # absent when only the raw probes could talk to the server
            proto["version"] = r["negotiated"]["version"].replace("TLSv", "")
            proto["cipherSuites"] = [{"name": r["negotiated"]["cipher"]}]
        comps[f"proto:{r['target']}"] = {
            "type": "cryptographic-asset",
            "bom-ref": f"proto:{r['target']}",
            "name": f"TLS endpoint {r['target']}",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": proto,
            },
            "properties": [
                {"name": "pqscan:pq-kex-supported", "value": str(r["pq_kex_supported"]).lower()},
                {"name": "pqscan:kex-group-refs", "value": ",".join(refs)},
            ],
        }
        if r.get("certificate"):
            _cert_components(r["certificate"], r["target"], comps)
    for c in cert_results:
        if "error" not in c:
            _cert_components(c, c["file"], comps)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
        },
        "components": list(comps.values()),
    }
