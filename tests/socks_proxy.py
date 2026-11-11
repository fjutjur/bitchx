#!/usr/bin/env python3
"""A configured SOCKS proxy is the only peer the client connects to.

Usage: python3 tests/socks_proxy.py source/BitchX [--ipv6]
A fake proxy and the destinations all listen on loopback.  Every case
checks that the destination itself never receives a connection.
"""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from compat import report


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
parser.add_argument("--ipv6", action="store_true")
args = parser.parse_args()


def wait_for(predicate, seconds=10, description="condition"):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {description}")


def exact(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise EOFError(data)
        data += chunk
    return data


class Proxy:
    """Record each connection: the SOCKS request and what follows it."""
    def __init__(self, mode):
        self.fail = mode == "fail"
        self.requests = []      # (address type, address bytes, port)
        self.first_bytes = []   # first byte of every connection
        self.after = bytearray()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        if mode == "down":
            self.listener.close()   # nothing listens on the port
            return
        self.listener.listen(8)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            conn.settimeout(10)
            first = exact(conn, 1)
            self.first_bytes.append(first[0])
            if first[0] != 5:
                return
            methods = exact(conn, 1)[0]
            exact(conn, methods)
            conn.sendall(b"\x05\x00")
            head = exact(conn, 4)
            assert head[:3] == b"\x05\x01\x00", head
            address = exact(conn, {1: 4, 4: 16}[head[3]])
            port = int.from_bytes(exact(conn, 2), "big")
            self.requests.append((head[3], address, port))
            if self.fail:
                conn.sendall(b"\x05\x05\x00\x01")
                return
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x1a\x0b")
            while chunk := conn.recv(4096):
                self.after.extend(chunk)
        except (OSError, EOFError):
            pass
        finally:
            conn.close()


class Destination:
    def __init__(self, family):
        self.listener = socket.socket(family)
        self.listener.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.setblocking(False)
        self.port = self.listener.getsockname()[1]

    def untouched(self):
        try:
            conn, _ = self.listener.accept()
        except BlockingIOError:
            return True
        conn.close()
        return False


class Client:
    def __init__(self, home):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-d", "-N", "-A", "-q", "review",
                                      "127.0.0.1:1"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        threading.Thread(target=self.read, daemon=True).start()
        self.send("/echo socks-ready")
        self.wait(b"socks-ready")

    def read(self):
        while chunk := os.read(self.proc.stdout.fileno(), 4096):
            self.output.extend(chunk)

    def send(self, command):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, marker, seconds=10):
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 seconds, marker.decode())
        assert marker in self.output, self.output[-4000:].decode(errors="replace")

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        assert b"ERROR: AddressSanitizer" not in self.output
        assert b"runtime error:" not in self.output


def run(name, family, server, proxy_mode, expect_types):
    """proxy_mode: "ok", "fail" (SOCKS5 refuses the request) or "down"."""
    dest = Destination(family)
    proxy = Proxy(proxy_mode)
    with tempfile.TemporaryDirectory(prefix="bitchx-socks-") as home:
        client = Client(Path(home))
        try:
            client.send("/set AUTO_RECONNECT OFF")
            client.send("/set CONNECT_TIMEOUT 5")
            client.send(f"/set SOCKS_PORT {proxy.port}")
            client.send("/set SOCKS_HOST 127.0.0.1")
            client.send("/server " + server.format(port=dest.port))
            if proxy_mode == "ok":
                wait_for(lambda: b"USER " in proxy.after or not dest.untouched(),
                         description=name + ": IRC through proxy")
                assert b"USER " in proxy.after, name + ": destination was contacted directly"
            elif proxy_mode == "fail":
                client.wait(b"server failed: Connection refused")
                if family == socket.AF_INET6:
                    client.wait(b"Not trying SOCKS4")
            else:
                client.wait(b"Unable to connect to SOCKS5 proxy")
            client.wait(b"Unable to connect to port" if proxy_mode != "ok" else b"Connecting to port")
            time.sleep(0.5)
            assert dest.untouched(), name + ": destination was contacted directly"
            if proxy_mode != "down":
                kind, address, port = proxy.requests[0]
                assert kind in expect_types, (name, kind)
                assert port == dest.port, (name, port, dest.port)
                assert address == (b"\x7f\x00\x00\x01" if kind == 1 else bytes(15) + b"\x01"), address
            if family == socket.AF_INET6 and proxy_mode == "fail":
                assert 4 not in proxy.first_bytes, name + ": SOCKS4 tried for an IPv6 address"
        finally:
            client.close()
            dest.listener.close()
            proxy.listener.close()
    print("PASS " + name)


run("IPv4 server goes through the proxy", socket.AF_INET, "127.0.0.1:{port}", "ok", (1,))
run("IPv4 server is not contacted when the proxy refuses", socket.AF_INET,
    "127.0.0.1:{port}", "fail", (1,))
run("IPv4 server is not contacted when the proxy is down", socket.AF_INET,
    "127.0.0.1:{port}", "down", ())
def ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


if args.ipv6 and not ipv6_loopback():
    report("SKIP", "4 IPv6 destination cases: this host has no ::1")
elif args.ipv6:
    run("IPv6 server goes through the proxy as a SOCKS5 IPv6 address", socket.AF_INET6,
        "::1,{port}", "ok", (4,))
    run("IPv6 server is not contacted and SOCKS4 is not tried when SOCKS5 refuses",
        socket.AF_INET6, "::1,{port}", "fail", (4,))
    run("IPv6 server is not contacted when the proxy is down", socket.AF_INET6,
        "::1,{port}", "down", ())
    run("server name with IPv6 and IPv4 addresses goes through the proxy", socket.AF_INET6,
        "localhost:{port}", "ok", (1, 4))
