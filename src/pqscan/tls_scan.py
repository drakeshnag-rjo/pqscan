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


def _split_target(text: str, default_port: int) -> tuple[str, int]:
    if "://" in text:
        parsed = urlparse(text)
        return parsed.hostname or "", default_port if parsed.port is None else parsed.port
    if text.startswith("["):  # [v6]:port
        host, _, rest = text[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if text.count(":") == 1:
        host, port = text.split(":")
        return host, int(port)
    return text, default_port


def parse_target(text: str, default_port: int = 443) -> tuple[str, int]:
    """Return (host, port). Raises ValueError for anything we cannot connect to."""
    host, port = _split_target(text.strip(), default_port)
    if not host:
        raise ValueError("missing host name")
    if not 0 < port < 65536:
        raise ValueError(f"port {port} out of range")
    if ":" not in host:
        host.encode("idna")  # UnicodeError (a ValueError) on empty or over-long labels
    return host, port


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


def _new_result(target: str, host: str, port: int | None, error: str | None = None) -> dict:
    return {
        "target": target,
        "host": host,
        "port": port,
        "reachable": False,
        "error": error,
        "negotiated": None,
        "certificate": None,
        "legacy_protocols": [],
        "tls13": None,
        "kex": [],
        "pq_kex_supported": False,
        "pq_kex_groups": [],
    }


def scan_host(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    result = _new_result(f"{host}:{port}", host, port)
    handshake = None
    try:
        handshake = _handshake(host, port, timeout)
    except (ssl.SSLError, ConnectionResetError, ConnectionAbortedError) as exc:
        # Something answered but our local OpenSSL could not complete a handshake
        # (e.g. a TLS 1.0-only or PQ-only server), so keep probing.
        result["error"] = f"{type(exc).__name__}: {exc}"
    except OSError as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    # The default handshake offers TLS 1.3, so a lower version here is the server's choice.
    declined_tls13 = ssl.HAS_TLSv1_3 and handshake is not None and handshake[0] != "TLSv1.3"

    for name, ver in LEGACY_VERSIONS:
        try:
            accepted = _handshake(host, port, timeout, ver)
        except (OSError, ValueError):
            continue
        result["legacy_protocols"].append(name)
        handshake = handshake or accepted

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
    if handshake is None and not statuses & {"supported", "no_tls13"}:
        return result
    result["reachable"] = True

    version = None
    if handshake is not None:
        version, cipher, der = handshake
        result["error"] = None
        result["negotiated"] = {"version": version, "cipher": cipher[0], "cipher_bits": cipher[2]}
        if der:
            try:
                result["certificate"] = describe_der(der)
            except Exception as exc:  # a certificate we cannot parse must not abort the scan
                result["error"] = f"certificate not parsed: {type(exc).__name__}: {exc}"
    if version == "TLSv1.3" or "supported" in statuses:
        result["tls13"] = True
    elif declined_tls13 or statuses <= {"no_tls13"}:
        result["tls13"] = False
    result["pq_kex_groups"] = [
        k["group"] for k in result["kex"] if k["status"] == "supported" and k["kind"] != "classical"
    ]
    result["pq_kex_supported"] = any(
        k["status"] == "supported" and k["kind"] in {"hybrid-pq", "pq"} for k in result["kex"]
    )
    return result


def scan_target(text: str, timeout: float = 5.0) -> dict:
    """Scan one target string; a bad target becomes an error row instead of an exception."""
    try:
        host, port = parse_target(text)
    except ValueError as exc:
        return _new_result(text, text, None, f"invalid target: {exc}")
    try:
        return scan_host(host, port, timeout)
    except Exception as exc:  # one broken endpoint must not abort the whole run
        return _new_result(f"{host}:{port}", host, port, f"{type(exc).__name__}: {exc}")


def scan_targets(targets: list[str], timeout: float = 5.0, workers: int = 16) -> list[dict]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda t: scan_target(t, timeout), targets))
