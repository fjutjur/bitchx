#!/usr/bin/env python3
"""A configured SOCKS proxy is the only peer the client connects to.

Usage: python3 tests/socks_proxy.py source/BitchX [--ipv6]
A fake proxy and the destinations all listen on loopback.  Every case
checks that the destination itself never receives a connection.
"""
import argparse
import atexit
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import report, require


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
parser.add_argument("--ipv6", action="store_true")
parser.add_argument("--stall", choices=("only", "skip"),
                    help="run only, or all but, the case that holds the client to a time limit")
args = parser.parse_args()


def interrupted(signum, frame):
    """Leave through the atexit handlers, so that no client outlives the test."""
    sys.exit(128 + signum)


for caught in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(caught, interrupted)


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


# A bound "host name" made of line breaks and terminal controls.
HOSTILE = b"\r\n\x1b[2J\x1b]0;owned\x07\x01evil\x7f"


def open_descriptors(pid):
    """Number of open descriptors of a process, or None without Linux procfs."""
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


class Proxy:
    """Record each connection: the SOCKS request and what follows it."""
    def __init__(self, mode):
        self.mode = mode
        self.fail = mode == "fail"
        self.requests = []      # (address type, address bytes, port)
        self.first_bytes = []   # first byte of every connection
        self.after = bytearray()
        self.peers = []         # source address of every connection
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        if mode == "down":
            # Bound but not listening: refused, and nobody else gets the port.
            return
        self.listener.listen(8)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, peer = self.listener.accept()
            except OSError:
                return
            self.peers.append(peer[0])
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            conn.settimeout(10)
            first = exact(conn, 1)
            self.first_bytes.append(first[0])
            if self.mode == "stall":
                conn.settimeout(20)
                while conn.recv(4096):
                    pass
                return
            if first[0] != 5:
                return
            methods = exact(conn, 1)[0]
            exact(conn, methods)
            conn.sendall(b"\x05\x00")
            head = exact(conn, 4)
            require(head[:3] == b"\x05\x01\x00", head)
            address = exact(conn, {1: 4, 4: 16}[head[3]])
            port = int.from_bytes(exact(conn, 2), "big")
            self.requests.append((head[3], address, port))
            if self.fail:
                conn.sendall(b"\x05\x05\x00\x01")
                return
            if self.mode == "hostile":
                conn.sendall(b"\x05\x00\x00\x03" + bytes([len(HOSTILE)]) + HOSTILE + b"\x1a\x0b")
            else:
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
    def __init__(self, home, irchost=None, switches=("-N",), startup_server="127.0.0.1:1", quick=True):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        if irchost:
            env["IRCHOST"] = irchost
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        self.output = bytearray()
        argv = [args.binary, "-d", *switches, "-A"]
        if quick:
            argv.append("-q")
        argv.extend(["review", startup_server])
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        # A client left behind has lost its stdin; it does not exit by itself.
        atexit.register(self.reap)
        threading.Thread(target=self.read, daemon=True).start()
        self.send("/echo socks-ready")
        self.wait(b"socks-ready")

    def reap(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()

    def read(self):
        while chunk := os.read(self.proc.stdout.fileno(), 4096):
            self.output.extend(chunk)

    def send(self, command):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, marker, seconds=10):
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 seconds, marker.decode())
        if marker not in self.output:
            raise AssertionError(self.output[-4000:].decode(errors="replace"))

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        require(b"ERROR: AddressSanitizer" not in self.output)
        require(b"runtime error:" not in self.output)


def run(name, family, server, proxy_mode, expect_types, irchost=None):
    """proxy_mode: "ok", "fail" (SOCKS5 refuses the request), "down",
    "hostile" (control bytes as the bound host name), "stall" (accepts and
    never answers) or "unresolved" (the proxy's name does not resolve).
    With irchost, every connection to the proxy must come from it."""
    dest = Destination(family)
    proxy = Proxy(proxy_mode)
    with tempfile.TemporaryDirectory(prefix="bitchx-socks-") as home:
        client = Client(Path(home), irchost)
        try:
            client.send("/set AUTO_RECONNECT OFF")
            # The stalling proxy keeps the default, which its time limit includes.
            if proxy_mode != "stall":
                client.send("/set CONNECT_DELAY 0")
            client.send("/set CONNECT_TIMEOUT " + ("2" if proxy_mode == "stall" else "5"))
            client.send(f"/set SOCKS_PORT {proxy.port}")
            # A label of more than 63 bytes is refused before any query is sent.
            client.send("/set SOCKS_HOST " +
                        ("a" * 70 + ".invalid" if proxy_mode == "unresolved" else "127.0.0.1"))
            client.send("/echo socks-configured")
            client.wait(b"socks-configured")
            before = open_descriptors(client.proc.pid)
            started = time.monotonic()
            client.send("/server " + server.format(port=dest.port))
            if proxy_mode == "hostile":
                wait_for(lambda: b"USER " in proxy.after or not dest.untouched(),
                         description=name + ": IRC through proxy")
                client.wait(b"proxy gave a host name, port 6667")
                for shown in (b"owned", b"evil", b"\x1b[2J", b"\x1b]0;"):
                    require(shown not in client.output, (name, shown))
            elif proxy_mode == "stall":
                client.wait(b"Unable to connect to port")
                elapsed = time.monotonic() - started
                # One CONNECT_TIMEOUT for SOCKS5 and SOCKS4 together, not two.
                require(1.8 < elapsed < 3.5, (name, elapsed))
                require(4 not in proxy.first_bytes, name + ": SOCKS4 tried after the deadline")
            elif proxy_mode == "unresolved":
                client.wait(b"Unable to resolve SOCKS proxy host address")
                for _ in range(5):
                    client.send("/server " + server.format(port=dest.port))
                client.send("/echo socks-repeated")
                client.wait(b"socks-repeated")
                after = open_descriptors(client.proc.pid)
                require(before is None or after <= before, (name, before, after))
            elif proxy_mode == "ok":
                wait_for(lambda: b"USER " in proxy.after or not dest.untouched(),
                         description=name + ": IRC through proxy")
                require(b"USER " in proxy.after, name + ": destination was contacted directly")
            elif proxy_mode == "fail":
                client.wait(b"server failed: Connection refused")
                if family == socket.AF_INET6:
                    client.wait(b"Not trying SOCKS4")
            else:
                client.wait(b"Unable to connect to SOCKS5 proxy")
            client.wait(b"Unable to connect to port" if proxy_mode not in ("ok", "hostile") else b"Connecting to port")
            time.sleep(0.5)
            require(dest.untouched(), name + ": destination was contacted directly")
            if proxy_mode in ("ok", "fail", "hostile"):
                kind, address, port = proxy.requests[0]
                require(kind in expect_types, (name, kind))
                require(port == dest.port, (name, port, dest.port))
                require(address == (b"\x7f\x00\x00\x01" if kind == 1 else bytes(15) + b"\x01"), address)
            if family == socket.AF_INET6 and proxy_mode == "fail":
                require(4 not in proxy.first_bytes, name + ": SOCKS4 tried for an IPv6 address")
            if irchost:
                expected = 2 if family == socket.AF_INET and proxy_mode == "fail" else 1
                require(len(proxy.peers) == expected, (name, proxy.peers))
                require(set(proxy.peers) == {irchost}, (name, proxy.peers))
        finally:
            client.close()
            dest.listener.close()
            proxy.listener.close()
    print("PASS " + name)


def write_saved_unset_socks(home):
    bx = home / ".BitchX"
    bx.mkdir(parents=True, exist_ok=True)
    sav = bx / "BitchX.sav"
    sav.write_bytes(b"SET -SOCKS_HOST\n")
    sav.chmod(0o600)


def run_missing_host(name, family, server, expect_types):
    """-S without SOCKS_HOST must refuse connections, even after BitchX.sav runs SET -SOCKS_HOST."""
    dest = Destination(family)
    proxy = Proxy("ok")
    target = server.format(port=dest.port)
    with tempfile.TemporaryDirectory(prefix="bitchx-socks-") as home:
        write_saved_unset_socks(Path(home))
        startup = Client(Path(home), switches=("-S",), startup_server=target, quick=False)
        try:
            startup.wait(b"SOCKS proxy requested (-S) without SOCKS_HOST set")
            startup.wait(b"Unable to connect to port")
            startup.send("/echo socks-startup-checked")
            startup.wait(b"socks-startup-checked")
            require(dest.untouched(), name + ": startup -S with BitchX.sav contacted destination directly")
        finally:
            startup.close()

    with tempfile.TemporaryDirectory(prefix="bitchx-socks-") as home:
        write_saved_unset_socks(Path(home))
        client = Client(Path(home), switches=("-N", "-S"), quick=False)
        try:
            client.send("/set AUTO_RECONNECT OFF")
            client.send("/server " + target)
            client.wait(b"SOCKS proxy requested (-S) without SOCKS_HOST set")
            client.wait(b"Unable to connect to port")
            require(dest.untouched(), name + ": interactive /server contacted destination directly")
            time.sleep(1.2)
            client.send(f"/set SOCKS_PORT {proxy.port}")
            client.send("/set SOCKS_HOST 127.0.0.1")
            client.send("/server " + target)
            wait_for(lambda: b"USER " in proxy.after or not dest.untouched(),
                     description=name + ": IRC through proxy once SOCKS_HOST is set")
            require(b"USER " in proxy.after, name + ": proxy did not receive IRC traffic")
            require(dest.untouched(), name + ": destination was contacted directly")
            kind, address, port = proxy.requests[0]
            require(kind in expect_types, (name, kind))
            require(port == dest.port, (name, port, dest.port))
            require(address == (b"\x7f\x00\x00\x01" if kind == 1 else bytes(15) + b"\x01"), address)
            client.send("/disconnect")
            client.send("/set -SOCKS_HOST")
            client.send("/server " + target)
            wait_for(lambda: client.output.count(b"SOCKS proxy requested (-S) without SOCKS_HOST set") >= 2,
                     description=name + ": /set -SOCKS_HOST does not disable -S")
            require(dest.untouched(), name + ": /set -SOCKS_HOST allowed direct connection under -S")
        finally:
            client.close()
            dest.listener.close()
            proxy.listener.close()
    print("PASS " + name)


def stalling_proxy():
    run("a stalling proxy holds the client for one CONNECT_TIMEOUT", socket.AF_INET,
        "127.0.0.1:{port}", "stall", ())


if args.stall == "only":
    stalling_proxy()
    sys.exit()

run_missing_host("-S without SOCKS_HOST refuses direct IPv4 connection",
                 socket.AF_INET, "127.0.0.1:{port}", (1,))
run("IPv4 server goes through the proxy", socket.AF_INET, "127.0.0.1:{port}", "ok", (1,))
run("IPv4 server is not contacted when the proxy refuses", socket.AF_INET,
    "127.0.0.1:{port}", "fail", (1,))
run("IPv4 server is not contacted when the proxy is down", socket.AF_INET,
    "127.0.0.1:{port}", "down", ())
run("IPv4 server is not contacted and no socket is left open when the proxy name does not resolve",
    socket.AF_INET, "127.0.0.1:{port}", "unresolved", ())
run("control bytes in the proxy's bound host name are not shown", socket.AF_INET,
    "127.0.0.1:{port}", "hostile", (1,))
if args.stall is None:
    stalling_proxy()


def can_bind(family, address):
    try:
        with socket.socket(family) as probe:
            probe.bind((address, 0))
    except OSError:
        return False
    return True


second_loopback = can_bind(socket.AF_INET, "127.0.0.2")
if second_loopback:
    run("SOCKS5 and the SOCKS4 retry both leave from the chosen local address",
        socket.AF_INET, "127.0.0.1:{port}", "fail", (1,), irchost="127.0.0.2")
else:
    report("SKIP", "local address cases: 127.0.0.2 cannot be bound on this host")


def ipv6_loopback():
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        return False
    return True


if args.ipv6 and not ipv6_loopback():
    report("SKIP", "5 IPv6 destination cases: this host has no ::1")
elif args.ipv6:
    run_missing_host("-S without SOCKS_HOST refuses direct IPv6 connection",
                     socket.AF_INET6, "::1,{port}", (4,))
    run("IPv6 server goes through the proxy as a SOCKS5 IPv6 address", socket.AF_INET6,
        "::1,{port}", "ok", (4,))
    run("IPv6 server is not contacted and SOCKS4 is not tried when SOCKS5 refuses",
        socket.AF_INET6, "::1,{port}", "fail", (4,))
    run("IPv6 server is not contacted when the proxy is down", socket.AF_INET6,
        "::1,{port}", "down", ())
    run("server name with IPv6 and IPv4 addresses goes through the proxy", socket.AF_INET6,
        "localhost:{port}", "ok", (1, 4))
    if second_loopback:
        run("IPv6 server: the proxy connection leaves from the chosen IPv4 local address",
            socket.AF_INET6, "::1,{port}", "ok", (4,), irchost="127.0.0.2")
