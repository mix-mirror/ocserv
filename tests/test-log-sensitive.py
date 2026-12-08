# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify REQ-WORKER-SEC-005: POST bodies are logged only at LOG_SENSITIVE (8)."""

import grp
import os
import pwd
import socket
import ssl
import subprocess
import sys
import tempfile
import time

MARKER = "Marker-Passw0rd-7781"


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(proc, port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, stderr = proc.communicate(timeout=5)
            raise RuntimeError(
                f"ocserv exited early (rc={proc.returncode}) before listening on 127.0.0.1:{port}:\n{stderr}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"ocserv did not listen on 127.0.0.1:{port} within {timeout}s")


def send_login_post(port: int) -> None:
    body = f"username=test&password={MARKER}".encode("ascii")
    req = (
        b"POST /auth HTTP/1.1\r\n"
        + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
        + b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + b"Connection: close\r\n\r\n"
        + body
    )
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            tls.sendall(req)
            resp = tls.recv(4096)
            if not resp.startswith(b"HTTP/1."):
                raise RuntimeError(f"unexpected HTTP response: {resp!r}")


def run_level(serv: str, srcdir: str, level: int) -> str:
    port = pick_port()
    user = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    with tempfile.TemporaryDirectory(prefix=f"ocserv-log-{level}-") as tmp:
        passwd = os.path.join(tmp, "passwd")
        with open(passwd, "w", encoding="utf-8") as f:
            f.write("test:*:!\n")
        sock = os.path.join(tmp, "ocserv.sock")
        ctl = os.path.join(tmp, "occtl.sock")
        pidfile = os.path.join(tmp, "ocserv.pid")
        cfg = os.path.join(tmp, "ocserv.conf")
        with open(cfg, "w", encoding="utf-8") as f:
            f.write(
                f'auth = "plain[passwd={passwd}]"\n'
                f"tcp-port = {port}\n"
                f"listen-host = 127.0.0.1\n"
                f"run-as-user = {user}\n"
                f"run-as-group = {group}\n"
                f"socket-file = {sock}\n"
                f"occtl-socket-file = {ctl}\n"
                f"pid-file = {pidfile}\n"
                f"use-occtl = false\n"
                f"device = vpns\n"
                f"server-cert = {srcdir}/certs/server-cert.pem\n"
                f"server-key = {srcdir}/certs/server-key.pem\n"
                f"ca-cert = {srcdir}/certs/ca.pem\n"
                f"isolate-workers = false\n"
                f"max-clients = 4\n"
                f"max-same-clients = 2\n"
                f"ipv4-network = 192.0.2.0/24\n"
                f"try-mtu-discovery = false\n"
            )
        proc = subprocess.Popen(
            [serv, "-e", "-f", "-d", str(level), "-c", cfg],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        try:
            wait_port(proc, port)
            send_login_post(port)
            time.sleep(0.3)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                _, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr = proc.communicate(timeout=5)
        return stderr


def main() -> int:
    serv = os.environ.get("SERV", "../src/ocserv")
    srcdir = os.environ.get("srcdir", ".")

    for level in (3, 4, 7):
        log = run_level(serv, srcdir, level)
        if MARKER in log:
            sys.stderr.write(
                f"FAIL: password marker leaked into log at level {level}\n{log}\n"
            )
            return 1

    log8 = run_level(serv, srcdir, 8)
    if MARKER not in log8:
        sys.stderr.write(
            f"FAIL: password marker missing at LOG_SENSITIVE (level 8)\n{log8}\n"
        )
        return 1

    print(
        "PASS: POST body logged only at LOG_SENSITIVE (levels 3, 4, 7 clean; level 8 logged)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
