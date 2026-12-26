"""Build and run the bundled PQ-enabled Go server, then scan it: `make scan-demo`.

This used to be a shell one-liner in the Makefile that needed /tmp, pkill and
`kill -200` (macOS only), so the demo could not run on Windows. The server also
forks an OpenSSL s_server child, which a plain terminate would leave running, so
stopping it is done by process group on POSIX and by terminate/kill on Windows.

Needs Go with a post-quantum toolchain: set PQGO to that `go` (PQGO=/path/to/pqgo
go) or put it first on PATH.
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GO_SRC = REPO / "tests" / "pqserver"


def find_go(explicit: str | None) -> list[str]:
    """Command prefix for the Go toolchain, honouring PQGO as a path or a name."""
    exe = explicit or os.environ.get("PQGO") or shutil.which("go")
    if not exe:
        raise SystemExit("no 'go' found: install Go 1.24+ or pass --go /path/to/go")
    return [exe]


def build_server(go: list[str], out_dir: Path) -> Path:
    out = out_dir / ("pqsrv.exe" if os.name == "nt" else "pqsrv")
    subprocess.run([*go, "build", "-o", str(out), "."], cwd=GO_SRC, check=True)
    return out


def start_server(binary: Path, addr: str) -> subprocess.Popen:
    """Start the server as the leader of a group so the whole tree can be stopped."""
    if os.name == "nt":
        return subprocess.Popen([str(binary), "-addr", addr])
    return subprocess.Popen([str(binary), "-addr", addr], start_new_session=True)


def stop_server(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        proc.terminate()
    else:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def wait_for_port(host: str, port: int, timeout: float = 15.0) -> bool:
    """Wait for the server to listen instead of sleeping a fixed number of seconds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as probe:
            probe.settimeout(0.5)
            if probe.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.1)
    return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--addr", default="127.0.0.1:9443", help="address for the test server")
    ap.add_argument("--go", help="path to a PQ-enabled go binary (or set PQGO)")
    ap.add_argument("--keep", action="store_true", help="leave the server running after the scan")
    args = ap.parse_args(argv)
    host, _, port = args.addr.partition(":")

    go = find_go(args.go)
    with tempfile.TemporaryDirectory(prefix="pqscan-demo-") as tmp:
        binary = build_server(go, Path(tmp))
        proc = start_server(binary, args.addr)
        try:
            if not wait_for_port(host, int(port)):
                print(f"server on {args.addr} never started listening", file=sys.stderr)
                return 1
            rc = subprocess.run([sys.executable, "-m", "pqscan", "tls", args.addr, "-v"]).returncode
            return rc
        finally:
            if args.keep:
                print(f"leaving the demo server running (pid {proc.pid}) on {args.addr}")
                proc.detach()
            else:
                stop_server(proc)


if __name__ == "__main__":
    raise SystemExit(main())
