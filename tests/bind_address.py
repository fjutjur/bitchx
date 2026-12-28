#!/usr/bin/env python3
"""Exercise /SERVER host parsing and local addresses set by IRCHOST or /HOSTNAME.

Usage: python3 tests/bind_address.py source/BitchX [--ipv6]
The server is a loopback listener.  No case may reach it from an address
other than the one that was asked for.
"""
import argparse
import atexit
from contextlib import closing
import os
from pathlib import Path
import select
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
    def __init__(self, home, irchost=None, server="127.0.0.1:1"):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), IRCLIB=str(home), TERM="xterm",
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        if irchost:
            env["IRCHOST"] = irchost
        argv = [args.binary, "-d", "-N", "-A", "-q", "review"]
        if server:
            argv.append(server)
        self.output = bytearray()
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE,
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


def empty_hosts(home):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        entry = f"127.0.0.1:{listener.getsockname()[1]}:keep"
        with closing(Client(home, server=entry)) as c:
            for i, bad in enumerate(("::1 6667", ":6667", ",6667"), 1):
                c.send(f"/server {bad}")
                c.send("/server -save")
                c.echo(f"checked-{i}")
                assert c.output.count(b"Empty server name") == i, c.output
                assert b"Connecting to port" not in c.output, c.output
                assert not select.select([listener], [], [], 0)[0], bad
                saved = (home / ".ircservers").read_text().splitlines()
                assert saved[1:] == [entry], saved
    print("PASS empty hosts leave server zero and its password untouched")


def invalid_servers(home):
    saved = home / ".ircservers"
    with closing(Client(home)) as c:
        c.send("/server -add [2001:db8::1]:6697:keep")
        c.send("/server -add [::10]:6667:first")
        c.send("/server -add [::1]:6667:last")
        c.send("/server -save")
        c.echo("baseline")
        entries = saved.read_text().splitlines()
        assert entries[-3:] == ["2001:db8::1,6697,keep", "::10,6667,first", "::1,6667,last"], entries

        # A missing closing bracket must never turn ::12 into ::1.
        for i, bad in enumerate(("[::1", "[2001:db8::12", "[]:6667", "[not-ipv6]:6667",
                                 "[]", "[group]x", "[a,b]", "[a:b:c]", "2001:db8::1")):
            saved.unlink()
            start = len(c.output)
            c.send(f"/server {bad}")
            c.send("/server -save")
            c.echo(f"invalid-{i}")
            error = b"Invalid server name" if bad.startswith("[") else b"For IPv6 use"
            assert error in c.output[start:], (bad, c.output[start:])
            assert b"Connecting to port" not in c.output, (bad, c.output)
            assert saved.read_text().splitlines() == entries, (bad, saved.read_text())

        # Exercise the prefix lookup directly, independently of parsing.
        c.send("/server -delete 2001")
        c.send("/server -delete [::1]")
        c.send("/server -save")
        c.echo("deleted")
        assert saved.read_text().splitlines() == entries[:-1], saved.read_text()
    print("PASS invalid server names leave the list intact and deletion matches IPv6 exactly")


def ipv6_servers(home):
    if args.ipv6 and not can_bind(socket.AF_INET6, "::1"):
        report("SKIP", "IPv6 server connections: this host has no ::1")
        return
    with socket.socket(socket.AF_INET6 if args.ipv6 else socket.AF_INET) as listener:
        listener.bind(("::1" if args.ipv6 else "127.0.0.1", 0))
        listener.listen()
        listener.settimeout(5)
        port = listener.getsockname()[1]
        saved = home / ".ircservers"
        rc = home / "servers.rc"
        with closing(Client(home)) as c:
            c.send(f"/server -add [::10]:{port}:first")
            c.send(f"/server -add [::1]:{port}:secret:alice:local")
            c.send("/server -add [2001:db8::1],+6697,other")
            c.send("/server -save")
            c.send(f"/saveirc -server -file {rc}")
            c.echo("saved")
        entries = saved.read_text()
        assert f"::10,{port},first\n" in entries, entries
        assert f"[local]\n::1,{port},secret\n" in entries, entries
        assert "2001:db8::1,+6697,other\n" in entries, entries
        assert f"SERVER -ADD ::1,{port},secret," in rc.read_text(), rc.read_text()

        def registration(password, nick, reconnect=None):
            with listener.accept()[0] as conn:
                conn.settimeout(5)
                with conn.makefile("rb") as wire:
                    if password:
                        assert wire.readline().rstrip() == b"PASS secret"
                    assert wire.readline().startswith(b"USER ")
                    assert wire.readline().rstrip() == b"NICK " + nick
                    if reconnect:
                        conn.sendall(b":s 001 %s :hi\r\n:s 376 %s :end\r\nPING :ok\r\n"
                                     % (nick, nick))
                        assert any(line.startswith(b"PONG") for line in wire)
                        reconnect.send("/reconnect")
                        assert any(line.startswith(b"QUIT ") for line in wire)

        # Try each spelling in a fresh process with no saved port unless
        # we explicitly load one from a file or the initial server list.
        def check(command, server="127.0.0.1:1", load=False, password=False,
                  nick=b"review", reconnect=False):
            with closing(Client(home, server=server)) as c:
                if load:
                    c.send(f"/load {rc}")
                c.send(command)
                c.wait(f"Connecting to port {port} of server ::1 [")
                if args.ipv6:
                    registration(password, nick, c if reconnect else None)
                    if reconnect:
                        registration(password, nick)
                else:
                    c.wait(f"Unable to connect to port {port} of server ::1")

        check(f"/server [::1]:{port}")
        check(f"/server [::1] {port}")
        check(f"/window server [::1]:{port}")
        check("/server [local]", server=None, password=True)
        check("/server [::1]", load=True, password=True)
        check("/server [test]", server=f"[test] [::1]:{port}:secret:alice",
              password=True, nick=b"alice", reconnect=True)

        for command in (f"/server [::1]:+{port}", f"/server -ssl [::1]:{port}"):
            with closing(Client(home)) as c:
                c.send(command)
                connecting = f"Connecting to port {port} of server ::1 [".encode()
                refused = b"TLS: refusing ::1: this BitchX was built without TLS"
                wait_for(lambda: connecting in c.output or refused in c.output,
                         description=command)
                if args.ipv6 and connecting in c.output:
                    with listener.accept()[0] as conn:
                        conn.settimeout(5)
                        # A TLS handshake record, before any IRC registration.
                        with conn.makefile("rb") as wire:
                            assert wire.read(2) == b"\x16\x03", command
                saved.unlink()
                c.send("/server -save")
                c.echo("tls-saved")
                assert f"::1,+{port}" in saved.read_text().splitlines(), saved.read_text()
    print("PASS bracketed IPv6 server commands, TLS, groups and both save formats")


with tempfile.TemporaryDirectory(prefix="bitchx-bind-") as td:
    root = Path(td)
    empty_hosts(root / "empty")
    invalid_servers(root / "invalid")
    ipv6_servers(root / "ipv6")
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
