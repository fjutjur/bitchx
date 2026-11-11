#!/usr/bin/env python3
"""The address in an outgoing DCC request, by family of the server connection.

Usage: python3 tests/dcc_offer_address.py source/BitchX [--ipv6]
The IRC server is a loopback listener; no DCC connection is ever made.
"""
import argparse
import atexit
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import report


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
parser.add_argument("--ipv6", action="store_true")
args = parser.parse_args()


def interrupted(signum, frame):
    """Leave through the atexit handlers, so that no client outlives the test."""
    sys.exit(128 + signum)


for caught in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(caught, interrupted)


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
        self.conn = None
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        try:
            conn, _ = self.listener.accept()
            self.conn = conn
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

    def userhost(self, host):
        """Answer every USERHOST request the client makes after registering."""
        time.sleep(0.5)
        count = bytes(self.data).count(b"USERHOST review")
        assert count, "no USERHOST request"
        self.conn.sendall(b":test.local 302 review :review=+user@%s\r\n" % host.encode() * count)

    def requests(self, nick):
        return re.findall(rb"PRIVMSG %s :\x01DCC (\S+) (\S+) (\d+) (\d+)" % nick.encode(),
                          bytes(self.data))


class Client:
    def __init__(self, home, options=()):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-d", "-N", "-A", "-q", *options, "review",
                                      "127.0.0.1:1"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        # A client left behind has lost its stdin; it does not exit by itself.
        atexit.register(self.reap)
        threading.Thread(target=self.read, daemon=True).start()
        self.send("/set auto_reconnect off")
        self.send("/set flood_protection off")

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


def session(home, family, target, options=()):
    server = Server(family)
    client = Client(home, options)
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

    def refused(server, client, nick, count):
        """The request for nick is refused for want of a NAT address; nothing is sent."""
        client.send(f"/dcc chat {nick}")
        wait_for(lambda: client.output.count(b"No NAT address to offer " + nick.encode()) == count,
                 description=f"refusal {count} for {nick}")
        flushed(server, client, f"MARK-{nick.upper()}-{count}")
        assert not server.requests(nick), server.requests(nick)

    # NAT mode from -Z learns the address from the server's USERHOST reply.
    # Until that has come nothing is offered; then that address is.
    server, client = session(root / "nat-late", socket.AF_INET, "127.0.0.1:{port}", ("-Z",))
    wait_for(lambda: b"USERHOST review" in server.data, description="USERHOST request")
    refused(server, client, "early", 1)
    server.userhost("192.0.2.9")
    client.wait(b"using NAT address for DCC")
    client.send("/dcc chat late")
    wait_for(lambda: len(server.requests("late")) == 1, description="DCC CHAT after USERHOST")
    assert int(server.requests("late")[0][2]) == 0xc0000209, server.requests("late")
    # On another server that address is not known again until it answers.
    second = Server(socket.AF_INET)
    client.send(f"/server 127.0.0.1:{second.port}")
    wait_for(lambda: b"USERHOST review" in second.data, description="USERHOST request to second server")
    refused(second, client, "again", 1)
    client.close()
    print("PASS NAT mode offers nothing before the USERHOST reply and its address after")

    # A reply that names an IPv6 address gives no IPv4 address to offer.
    server, client = session(root / "nat-v6", socket.AF_INET, "127.0.0.1:{port}", ("-Z",))
    wait_for(lambda: b"USERHOST review" in server.data, description="USERHOST request")
    server.userhost("2001:db8::1")
    client.wait(b"no IPv4 address for our host")
    refused(server, client, "peer", 1)
    client.close()
    print("PASS NAT mode with an IPv6 USERHOST reply offers nothing")

    # NAT_ADDRESS must be an IPv4 address; anything else offers nothing.
    server, client = session(root / "nat-set", socket.AF_INET, "127.0.0.1:{port}")
    for count, value in enumerate(("2001:db8::1", "999.1.2.3", "1.2.3"), 1):
        client.send(f"/set NAT_ADDRESS {value}")
        client.wait(f"NAT_ADDRESS {value} is not an IPv4 address".encode())
        refused(server, client, "peer", count)
    client.send("/set NAT_ADDRESS 192.0.2.7")
    client.send("/dcc chat peer")
    wait_for(lambda: len(server.requests("peer")) == 1, description="DCC CHAT with NAT_ADDRESS")
    assert int(server.requests("peer")[0][2]) == 0xc0000207, server.requests("peer")
    print("PASS NAT_ADDRESS that is not an IPv4 address offers nothing")

    # Neither 0.0.0.0 nor 255.255.255.255 is an address to offer, whether
    # from NAT_ADDRESS or from the server's USERHOST reply.
    other, client2 = session(root / "nat-bcast", socket.AF_INET, "127.0.0.1:{port}")
    for count, value in enumerate(("255.255.255.255", "0.0.0.0"), 1):
        client2.send(f"/set NAT_ADDRESS {value}")
        refused(other, client2, "peer", count)
    client2.close()
    for name, host in (("gateway-bcast", "255.255.255.255"), ("gateway-zero", "0.0.0.0")):
        other, client2 = session(root / name, socket.AF_INET, "127.0.0.1:{port}")
        client2.send("/set DCC_USE_GATEWAY_ADDR ON")
        other.userhost(host)
        client2.send("/dcc chat peer")
        client2.wait(b"No IPv4 address to offer peer")
        flushed(other, client2, "MARK-GATEWAY")
        assert not other.requests("peer"), (host, other.requests("peer"))
        client2.close()
    print("PASS 0.0.0.0 and 255.255.255.255 are not offered")

    # A request that cannot be repeated is closed: nothing listens on its
    # port any more, and a later request starts a new DCC.
    waiting = int(server.requests("peer")[0][3])
    client.send("/set NAT_ADDRESS 1.2.3")
    client.send("/dcc chat peer")
    wait_for(lambda: client.output.count(b"No NAT address to offer peer") == 4,
             description="refused repeat")
    flushed(server, client, "MARK-REPEAT")
    assert len(server.requests("peer")) == 1, server.requests("peer")
    try:
        socket.create_connection(("127.0.0.1", waiting), timeout=5).close()
        raise AssertionError("the refused DCC is still listening")
    except ConnectionRefusedError:
        pass
    client.send("/set NAT_ADDRESS 192.0.2.7")
    client.send("/dcc chat peer")
    wait_for(lambda: len(server.requests("peer")) == 2, description="new DCC CHAT")
    socket.create_connection(("127.0.0.1", int(server.requests("peer")[1][3])), timeout=5).close()
    client.close()
    print("PASS a waiting DCC whose request cannot be repeated is closed")

    # A WINDOW hook on that refusal may close the waiting DCC itself.  The
    # repeat then has nothing left to close, and must not close or count
    # anything else: the next DCC is number 1.
    server, client = session(root / "repeat-hook", socket.AF_INET, "127.0.0.1:{port}")
    client.send("/set NAT_ADDRESS 192.0.2.7")
    client.send("/dcc chat peer")
    wait_for(lambda: len(server.requests("peer")) == 1, description="DCC CHAT request")
    waiting = int(server.requests("peer")[0][3])
    # ^on: the hook must not see its own "added" message.
    client.send('/^on +WINDOW "*No NAT address to offer peer*" {dcc close chat peer;echo HOOK-RAN}')
    client.send("/set NAT_ADDRESS 1.2.3")
    client.send("/dcc chat peer")
    client.wait(b"HOOK-RAN")
    try:
        socket.create_connection(("127.0.0.1", waiting), timeout=5).close()
        raise AssertionError("the refused DCC is still listening")
    except ConnectionRefusedError:
        pass
    client.send("/^on ^DCC_STAT * {echo DCC-NUMBER $0}")
    server.conn.sendall(b":other!u@h PRIVMSG review :\x01DCC SEND next.bin 2130706433 5000 1\x01\r\n")
    client.wait(b"next.bin")
    client.send("/dcc list")
    client.send("/echo listed-next")
    client.wait(b"listed-next")
    numbers = re.findall(rb"DCC-NUMBER (-?\d+)", bytes(client.output))
    assert numbers == [b"1"], (numbers, client.output[-3000:].decode(errors="replace"))
    client.close()
    print("PASS a hook that closes the refused DCC leaves the others and the count alone")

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
        print("PASS IPv6 server connection: NAT_ADDRESS is offered, also when repeated")

        # With NAT_ADDRESS taken away again the waiting DCCs cannot be
        # repeated and are closed.
        client.send("/set -NAT_ADDRESS")
        for nick, command in (("peer", "/dcc chat peer"), ("other", f"/dcc send other {payload}")):
            waiting = int(server.requests(nick)[0][3])
            client.send(command)
            client.wait(b"No IPv4 address to offer " + nick.encode())
            client.send(f"/echo closed-{nick}")
            client.wait(f"closed-{nick}".encode())
            try:
                socket.create_connection(("127.0.0.1", waiting), timeout=5).close()
                raise AssertionError(f"the refused DCC to {nick} is still listening")
            except ConnectionRefusedError:
                pass
        client.close()
        print("PASS IPv6 server connection: without NAT_ADDRESS a waiting DCC is closed on repeat")
