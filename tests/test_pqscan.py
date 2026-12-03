import datetime as dt
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pqscan import probe
from pqscan.cbom import build_cbom
from pqscan.certs import scan_cert_files
from pqscan.code_scan import scan_code
from pqscan.score import score, tls_findings
from pqscan.tls_scan import parse_target, scan_host

HERE = Path(__file__).parent


def make_cert(key, days=90, cn="test.local", sign_hash=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, sign_hash or hashes.SHA256())
    )


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


# ---- parser unit tests ------------------------------------------------------


def server_hello(random, group, version=0x0304):
    exts = struct.pack("!HHH", 43, 2, version) + struct.pack("!HHH", 51, 2, group)
    body = b"\x03\x03" + random + b"\x00" + b"\x13\x02" + b"\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def test_hrr_selecting_requested_group_is_supported():
    out = probe.parse_server_response(server_hello(probe.HRR_RANDOM, 0x11EC), 0x11EC)
    assert out.status == "supported" and out.detail == "HelloRetryRequest"


def test_hrr_selecting_other_group_is_unsupported():
    out = probe.parse_server_response(server_hello(probe.HRR_RANDOM, 0x001D), 0x11EC)
    assert out.status == "unsupported"


def test_alerts():
    assert probe.parse_server_response(b"\x15\x03\x03\x00\x02\x02\x28", 0x11EC).status == "unsupported"
    assert probe.parse_server_response(b"\x15\x03\x03\x00\x02\x02\x46", 0x11EC).status == "no_tls13"


def test_tls12_serverhello_is_no_tls13():
    exts = b""
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\xc0\x2f" + b"\x00" + struct.pack("!H", 0) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    assert probe.parse_server_response(rec, 0x11EC).status == "no_tls13"


def test_malformed_and_empty():
    assert probe.parse_server_response(b"", 1).status == "error"
    assert probe.parse_server_response(b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x03", 1).status == "error"


def test_client_hello_is_well_formed():
    ch = probe.build_client_hello("example.com", [0x11EC])
    assert ch[0] == 0x16
    assert struct.unpack("!H", ch[3:5])[0] == len(ch) - 5
    assert struct.unpack("!H", struct.pack("!H", 0x11EC)) and b"\x11\xec" in ch
    assert b"example.com" in ch


def test_parse_target():
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("example.com:8443") == ("example.com", 8443)
    assert parse_target("https://example.com/path") == ("example.com", 443)
    assert parse_target("[::1]:9443") == ("::1", 9443)


# ---- certificate + code scan ------------------------------------------------


def test_cert_scan(tmp_path):
    rsa_key = rsa.generate_private_key(65537, 2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "a.pem").write_bytes(make_cert(rsa_key).public_bytes(serialization.Encoding.PEM))
    (tmp_path / "b.crt").write_bytes(make_cert(ec_key, days=5).public_bytes(serialization.Encoding.DER))
    (tmp_path / "c.pem").write_text("not a cert")
    res = scan_cert_files(tmp_path)
    good = {r["public_key"]["label"]: r for r in res if "error" not in r}
    assert set(good) == {"RSA-2048", "ECDSA-secp256r1"}
    assert all(r["quantum_status"] == "vulnerable" for r in good.values())
    assert good["ECDSA-secp256r1"]["days_until_expiry"] <= 5
    assert sum(1 for r in res if "error" in r) == 1


def test_code_scan(tmp_path):
    (tmp_path / "gen.sh").write_text("openssl genrsa -out k.pem 2048\nssl_protocols TLSv1 TLSv1.2;\n")
    (tmp_path / "x.py").write_text("hashlib.md5(b'')\nkey = ec.generate_private_key(ec.SECP256R1())\n")
    ids = {f["id"] for f in scan_code(tmp_path)}
    assert {"RSA-KEYGEN", "TLS-OLD-PROTO", "WEAK-HASH-CIPHER", "ECC-USAGE"} <= ids


def test_scoring_and_mosca():
    r = {
        "reachable": True,
        "tls13": True,
        "legacy_protocols": [],
        "kex": [],
        "pq_kex_supported": False,
        "pq_kex_groups": [],
        "negotiated": {"version": "TLSv1.3", "cipher": "x", "cipher_bits": 256},
        "certificate": None,
        "error": None,
    }
    plain = tls_findings(r)
    assert plain[0]["id"] == "PQ-KEX-MISSING" and plain[0]["severity"] == "high"
    risky = tls_findings(r, data_lifetime_years=10)
    assert risky[0]["severity"] == "critical"
    assert score(plain)[0] == 75


# ---- live integration -------------------------------------------------------


@pytest.fixture(params=["classical", "default"])
def python_server(tmp_path, request):
    key = rsa.generate_private_key(65537, 2048)
    cert = make_cert(key, cn="localhost")
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    if request.param == "classical":
        ctx.set_ecdh_curve("prime256v1")  # restrict key-exchange groups
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.3)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (OSError, ssl.SSLError):
                pass

    t = threading.Thread(target=loop, daemon=True)
    t.start()
    yield srv.getsockname()[1], request.param
    stop.set()
    srv.close()


def test_scan_python_server(python_server):
    port, mode = python_server
    r = scan_host("127.0.0.1", port, timeout=3)
    assert r["reachable"] and r["negotiated"]["version"] == "TLSv1.3"
    # OpenSSL >= 3.5 offers X25519MLKEM768 by default; restricting groups must switch it off
    assert r["pq_kex_supported"] is (mode == "default")
    assert r["certificate"]["public_key"]["label"] == "RSA-2048"
    assert {k["group"]: k["status"] for k in r["kex"]}["secp256r1"] == "supported"
    ids = {f["id"] for f in tls_findings(r)}
    assert ("PQ-KEX-MISSING" in ids) is (mode == "classical")


@pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not installed")
@pytest.mark.parametrize("classical,expect_pq", [(False, True), (True, False)])
def test_scan_go_server(tmp_path, classical, expect_pq):
    port = free_port()
    exe = tmp_path / "pqserver"
    subprocess.run(["go", "build", "-o", str(exe), "."], cwd=HERE / "pqserver", check=True)
    args = [str(exe), "-addr", f"127.0.0.1:{port}"] + (["-classical"] if classical else [])
    proc = subprocess.Popen(args, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(port)
        r = scan_host("127.0.0.1", port, timeout=3)
        assert r["pq_kex_supported"] is expect_pq
        if expect_pq:
            assert "X25519MLKEM768" in r["pq_kex_groups"]
        cbom = build_cbom([r], [])
        assert cbom["bomFormat"] == "CycloneDX" and cbom["components"]
    finally:
        proc.terminate()
