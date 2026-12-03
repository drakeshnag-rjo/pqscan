"""Scan a TLS endpoint: protocol versions, cipher, certificate, PQ key exchange."""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .certs import describe_der
from .probe import PROBE_GROUPS, probe_group

LEGACY_VERSIONS = (
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
)


def parse_target(text: str, default_port: int = 443) -> tuple[str, int]:
    text = text.strip()
    if "://" in text:
        parsed = urlparse(text)
        return parsed.hostname or text, parsed.port or default_port
    if text.startswith("["):  # [v6]:port
        host, _, rest = text[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, int(port)
    return text, default_port


def _handshake(host: str, port: int, timeout: float, version: ssl.TLSVersion | None = None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # inspection only: we want to see any certificate
    if version is not None:
        ctx.minimum_version = ctx.maximum_version = version
        if version < ssl.TLSVersion.TLSv1_2:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def _accepts(host: str, port: int, timeout: float, version: ssl.TLSVersion) -> bool:
    try:
        _handshake(host, port, timeout, version)
        return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def scan_host(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    result: dict = {
        "target": f"{host}:{port}",
        "host": host,
        "port": port,
        "reachable": False,
        "error": None,
        "negotiated": None,
        "certificate": None,
        "legacy_protocols": [],
        "tls13": None,
        "kex": [],
        "pq_kex_supported": False,
        "pq_kex_groups": [],
    }
    try:
        version, cipher, der = _handshake(host, port, timeout)
    except (OSError, ssl.SSLError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result
    result["reachable"] = True
    result["negotiated"] = {"version": version, "cipher": cipher[0], "cipher_bits": cipher[2]}
    if der:
        result["certificate"] = describe_der(der)
    result["legacy_protocols"] = [name for name, ver in LEGACY_VERSIONS if _accepts(host, port, timeout, ver)]
    for group in PROBE_GROUPS:
        outcome = probe_group(host, port, group, timeout)
        result["kex"].append(
            {
                "group": group.name,
                "kind": group.kind,
                "status": outcome.status,
                "detail": outcome.detail,
            }
        )
    statuses = {k["status"] for k in result["kex"]}
    result["tls13"] = (
        True if version == "TLSv1.3" or "supported" in statuses else False if statuses <= {"no_tls13"} else None
    )
    result["pq_kex_groups"] = [
        k["group"] for k in result["kex"] if k["status"] == "supported" and k["kind"] != "classical"
    ]
    result["pq_kex_supported"] = any(
        k["status"] == "supported" and k["kind"] in {"hybrid-pq", "pq"} for k in result["kex"]
    )
    return result


def scan_targets(targets: list[str], timeout: float = 5.0, workers: int = 16) -> list[dict]:
    parsed = [parse_target(t) for t in targets]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda hp: scan_host(hp[0], hp[1], timeout), parsed))
