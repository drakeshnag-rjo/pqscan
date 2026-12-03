"""Raw TLS 1.3 probe that detects post-quantum key-exchange support.

Python's ``ssl`` module cannot choose key-exchange groups, and the local OpenSSL
may be too old to know ML-KEM. So we speak just enough TLS ourselves: send a
ClientHello that offers exactly one group and *no* key share. A compliant TLS 1.3
server that supports the group answers with a HelloRetryRequest naming it; one
that does not answers with an alert. No ML-KEM math is needed on our side.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


@dataclass(frozen=True)
class Group:
    code: int
    name: str
    kind: str  # hybrid-pq | hybrid-pq-legacy | pq | classical


PROBE_GROUPS = (
    Group(0x11EC, "X25519MLKEM768", "hybrid-pq"),
    Group(0x11EB, "SecP256r1MLKEM768", "hybrid-pq"),
    Group(0x11ED, "SecP384r1MLKEM1024", "hybrid-pq"),
    Group(0x0201, "MLKEM768", "pq"),
    Group(0x6399, "X25519Kyber768Draft00", "hybrid-pq-legacy"),
    Group(0x001D, "x25519", "classical"),
    Group(0x0017, "secp256r1", "classical"),
)

# Alerts that mean "I understood you and will not do this". Anything else is inconclusive.
REFUSAL_ALERTS = {40, 47, 71}

# ECDSA, EdDSA, RSA-PSS, RSA PKCS#1 and ML-DSA. A server whose certificate type is
# missing here aborts the handshake, which would look like "group unsupported".
SIGNATURE_SCHEMES = (
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
    0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B,
    0x0401, 0x0501, 0x0601,
    0x0904, 0x0905, 0x0906,
)  # fmt: skip

ALERTS = {
    40: "handshake_failure",
    47: "illegal_parameter",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    112: "unrecognized_name",
}


@dataclass
class ProbeOutcome:
    status: str  # supported | unsupported | no_tls13 | error
    detail: str = ""
    selected_group: int | None = None


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_client_hello(sni: str | None, group_codes: list[int]) -> bytes:
    suites = b"".join(struct.pack("!H", s) for s in (0x1302, 0x1301, 0x1303))
    exts = b""
    if sni and not _is_ip(sni):
        name = sni.encode("idna")
        entry = struct.pack("!BH", 0, len(name)) + name
        exts += _ext(0, struct.pack("!H", len(entry)) + entry)
    groups = b"".join(struct.pack("!H", g) for g in group_codes)
    exts += _ext(10, struct.pack("!H", len(groups)) + groups)
    sigs = b"".join(struct.pack("!H", s) for s in SIGNATURE_SCHEMES)
    exts += _ext(13, struct.pack("!H", len(sigs)) + sigs)
    exts += _ext(43, b"\x02\x03\x04")  # supported_versions: TLS 1.3 only
    exts += _ext(51, b"\x00\x00")  # key_share: empty list -> forces HelloRetryRequest
    session_id = os.urandom(32)
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", len(suites))
        + suites
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def parse_server_response(record: bytes, requested: int) -> ProbeOutcome:
    if len(record) < 5:
        return ProbeOutcome("error", "empty or truncated response")
    ctype, payload = record[0], record[5:]
    if ctype == 0x15:
        desc = payload[1] if len(payload) >= 2 else -1
        name = ALERTS.get(desc, str(desc))
        if desc == 70:
            return ProbeOutcome("no_tls13", f"alert {name}")
        if desc in REFUSAL_ALERTS:
            return ProbeOutcome("unsupported", f"alert {name}")
        return ProbeOutcome("error", f"alert {name}")
    if ctype != 0x16 or len(payload) < 4 or payload[0] != 2:
        return ProbeOutcome("error", f"unexpected record type {ctype:#x}")
    body = payload[4:]
    try:
        random = body[2:34]
        off = 35 + body[34] + 3  # session id, cipher suite (2), compression (1)
        ext_len = struct.unpack_from("!H", body, off)[0]
        off += 2
        end = off + ext_len
        version = group = None
        while off + 4 <= end:
            et, el = struct.unpack_from("!HH", body, off)
            off += 4
            data = body[off : off + el]
            off += el
            if et == 43:
                version = struct.unpack("!H", data[:2])[0]
            elif et == 51:
                group = struct.unpack("!H", data[:2])[0]
    except (IndexError, struct.error):
        return ProbeOutcome("error", "malformed ServerHello")
    if version != 0x0304:
        return ProbeOutcome("no_tls13", "server negotiated TLS 1.2 or older")
    how = "HelloRetryRequest" if random == HRR_RANDOM else "ServerHello"
    if group == requested:
        return ProbeOutcome("supported", how, group)
    return ProbeOutcome("unsupported", f"server selected group {group}", group)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def probe_group(host: str, port: int, group: Group, timeout: float = 5.0) -> ProbeOutcome:
    try:
        hello = build_client_hello(host, [group.code])
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            header = _recv_exact(sock, 5)
            if len(header) < 5:
                return ProbeOutcome("error", "connection closed without a TLS record")
            length = struct.unpack("!H", header[3:5])[0]
            payload = _recv_exact(sock, length)
            return parse_server_response(header + payload, group.code)
    except (OSError, UnicodeError) as exc:
        return ProbeOutcome("error", f"{type(exc).__name__}: {exc}")
