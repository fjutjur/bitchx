#!/usr/bin/env python3
"""The address in an outgoing DCC request, by family of the server connection.

Usage: python3 tests/dcc_offer_address.py source/BitchX [--ipv6]
The IRC server is a loopback listener; no DCC connection is ever made.
"""
import argparse
import os
from pathlib import Path
import re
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


def wait_for(predicate, seconds=8, description="condition"):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {description}")


class Server:
    def __init__(self, family):
        self.listener = socket.socket(family)
        self.listener.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.data = bytearray()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        try:
            conn, _ = self.listener.accept()
            registered = False
            while chunk := conn.recv(4096):
                self.data.extend(chunk)
                if b"USER " in self.data and not registered:
                    conn.sendall(b":test.local 001 review :Welcome\r\n"
                                 b":test.local 004 review test.local test-1 iow ovbnt\r\n"
                                 b":test.local 376 review :End of MOTD\r\n")
                    registered = True
        except OSError:
            pass

    def requests(self, nick):
        return re.findall(rb"PRIVMSG %s :\x01DCC (\S+) (\S+) (\d+) (\d+)" % nick.encode(),
                          bytes(self.data))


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
        self.send("/set auto_reconnect off")
        self.send("/set flood_protection off")

    def read(self):
        while chunk := os.read(self.proc.stdout.fileno(), 4096):
            self.output.extend(chunk)

    def send(self, command):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, marker):
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 description=marker.decode())
        assert marker in self.output, self.output[-4000:].decode(errors="replace")

    def close(self):
        if self.proc.poll() is None:
            self.send("/quit")
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        assert b"ERROR: AddressSanitizer" not in self.output
        assert b"runtime error:" not in self.output


def session(home, family, target):
    server = Server(family)
    client = Client(home)
    client.send("/server " + target.format(port=server.port))
    client.wait(b"Welcome")
    return server, client


def flushed(server, client, marker):
    """Everything the client sent before this point has reached the server."""
    client.send(f"/quote {marker}")
    wait_for(lambda: marker.encode() in server.data, description=marker)


with tempfile.TemporaryDirectory(prefix="bitchx-dcc-offer-") as td:
    root = Path(td)
    payload = root / "payload.bin"
    payload.write_bytes(b"x" * 64)

    # Over IPv4 the local address of the server connection is offered, and
    # offered again when the request is repeated.
    server, client = session(root / "v4", socket.AF_INET, "127.0.0.1:{port}")
    client.send("/dcc chat peer")
    wait_for(lambda: len(server.requests("peer")) == 1, description="DCC CHAT request")
    client.send("/dcc chat peer")
    wait_for(lambda: len(server.requests("peer")) == 2, description="repeated DCC CHAT request")
    client.send(f"/dcc send other {payload}")
    wait_for(lambda: len(server.requests("other")) == 1, description="DCC SEND request")
    client.send(f"/dcc send other {payload}")
    wait_for(lambda: len(server.requests("other")) == 2, description="repeated DCC SEND request")
    for kind, _, address, _ in server.requests("peer") + server.requests("other"):
        assert int(address) == 0x7f000001, (kind, address)
    print("PASS IPv4 server connection: DCC offers its local address")

    # A repeated request names the port of the first, and that port is
    # the one the client listens on.
    for nick in ("peer", "other"):
        first, repeat = (int(request[3]) for request in server.requests(nick))
        assert first == repeat, (nick, first, repeat)
        socket.create_connection(("127.0.0.1", repeat), timeout=5).close()
    client.close()
    print("PASS a repeated DCC request carries the listening port of the first")

    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
        ipv6_loopback = True
    except OSError:
        ipv6_loopback = False
    if args.ipv6 and not ipv6_loopback:
        report("SKIP", "2 IPv6 server connection cases: this host has no ::1")
    elif args.ipv6:
        # Over IPv6 there is no IPv4 address: nothing is offered.
        server, client = session(root / "v6", socket.AF_INET6, "::1,{port}")
        client.send("/dcc chat peer")
        client.wait(b"No IPv4 address to offer peer")
        client.send(f"/dcc send peer {payload}")
        wait_for(lambda: client.output.count(b"No IPv4 address to offer peer") == 2,
                 description="refused DCC SEND")
        flushed(server, client, "MARK-REFUSED")
        assert b"DCC" not in server.data, bytes(server.data)
        print("PASS IPv6 server connection: DCC CHAT and SEND are refused, nothing is sent")

        # NAT_ADDRESS supplies one, for the request and for its repeat.
        client.send("/set NAT_ADDRESS 192.0.2.7")
        client.send("/dcc chat peer")
        wait_for(lambda: len(server.requests("peer")) == 1, description="DCC CHAT with NAT_ADDRESS")
        client.send("/dcc chat peer")
        wait_for(lambda: len(server.requests("peer")) == 2, description="repeated DCC CHAT")
        client.send(f"/dcc send other {payload}")
        wait_for(lambda: len(server.requests("other")) == 1, description="DCC SEND with NAT_ADDRESS")
        client.send(f"/dcc send other {payload}")
        wait_for(lambda: len(server.requests("other")) == 2, description="repeated DCC SEND")
        for kind, _, address, _ in server.requests("peer") + server.requests("other"):
            assert int(address) == 0xc0000207, (kind, address)
        client.close()
        print("PASS IPv6 server connection: NAT_ADDRESS is offered, also when repeated")
