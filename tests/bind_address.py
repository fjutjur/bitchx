#!/usr/bin/env python3
"""A local address chosen with IRCHOST or /HOSTNAME is used or the connect fails.

Usage: python3 tests/bind_address.py source/BitchX [--ipv6]
The server is a loopback listener.  No case may reach it from an address
other than the one that was asked for.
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
args = parser.parse_args()


def interrupted(signum, frame):
    """Leave through the atexit handlers, so that no client outlives the test."""
    sys.exit(128 + signum)


for caught in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(caught, interrupted)

# A label of more than 63 bytes is refused before any query is sent.
UNRESOLVABLE = "a" * 70 + ".invalid"


def wait_for(predicate, seconds=8, description="condition"):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {description}")


class Server:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(4)
        self.port = self.listener.getsockname()[1]
        self.sources = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, peer = self.listener.accept()
            except OSError:
                return
            self.sources.append(peer[0])
            conn.close()


class Client:
    def __init__(self, home, irchost):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", IRCHOST=irchost,
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-d", "-N", "-A", "-q", "review",
                                      "127.0.0.1:1"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        # A client left behind has lost its stdin; it does not exit by itself.
        atexit.register(self.reap)
        threading.Thread(target=self.read, daemon=True).start()
        self.send("/set auto_reconnect off")
        self.send("/set connect_delay 0")
        self.send("/set connect_timeout 5")
        self.echo("ready")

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

    def wait(self, marker):
        marker = marker.encode()
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 description=marker.decode())
        if marker not in self.output:
            raise AssertionError(self.output[-4000:].decode(errors="replace"))

    def echo(self, marker):
        self.send(f"/echo bind-{marker}")
        self.wait(f"bind-{marker}")

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        require(b"ERROR: AddressSanitizer" not in self.output)
        require(b"runtime error:" not in self.output)


def refused(root, name, irchost, hostname=None, socks=False):
    """The connect must fail and the server must not hear from the client.
    With socks, a SOCKS proxy is configured and must not hear from it
    either: the connection to the proxy is bound like any other."""
    server = Server()
    proxy = Server() if socks else None
    client = Client(root / name, irchost)
    try:
        if hostname:
            client.send(f"/hostname {hostname}")
            client.wait("Local host name is now")
        if proxy:
            client.send(f"/set socks_port {proxy.port}")
            client.send("/set socks_host 127.0.0.1")
        client.send(f"/server 127.0.0.1:{server.port}")
        client.wait(f"Unable to connect to port {server.port}")
        client.echo("done")
        time.sleep(0.3)
        require(not server.sources, (name, server.sources))
        if proxy:
            require(not proxy.sources, (name, proxy.sources))
    finally:
        client.close()
        server.listener.close()
        if proxy:
            proxy.listener.close()


def can_bind(family, address):
    try:
        with socket.socket(family) as probe:
            probe.bind((address, 0))
    except OSError:
        return False
    return True


with tempfile.TemporaryDirectory(prefix="bitchx-bind-") as td:
    root = Path(td)
    second_loopback = can_bind(socket.AF_INET, "127.0.0.2")

    if second_loopback:
        server = Server()
        client = Client(root / "bound", "127.0.0.2")
        client.send(f"/server 127.0.0.1:{server.port}")
        wait_for(lambda: server.sources, description="connection from 127.0.0.2")
        require(server.sources[0] == "127.0.0.2", server.sources)
        client.close()
        server.listener.close()
        print("PASS the chosen local address is the one the server sees")
    else:
        report("SKIP", "2 cases: 127.0.0.2 cannot be bound on this host")

    refused(root, "unresolved", UNRESOLVABLE)
    print("PASS a local address that does not resolve fails the connect")

    refused(root, "not-local", "192.0.2.1")
    print("PASS a local address that cannot be bound fails the connect")

    refused(root, "socks-unresolved", UNRESOLVABLE, socks=True)
    print("PASS through a SOCKS proxy, a local address that does not resolve fails the connect")

    if second_loopback:
        refused(root, "hostname-unresolved", "127.0.0.2", hostname=UNRESOLVABLE)
        print("PASS /HOSTNAME to a name that does not resolve does not keep the old address")

    if args.ipv6 and can_bind(socket.AF_INET6, "::1"):
        refused(root, "other-family", "::1")
        print("PASS an IPv6 local address fails the connect to an IPv4 server")
        refused(root, "socks-other-family", "::1", socks=True)
        print("PASS an IPv6 local address fails the connect through an IPv4 SOCKS proxy")
    elif args.ipv6:
        report("SKIP", "1 case: this host has no ::1")
