#!/usr/bin/env python3
"""A server name with several addresses: the client goes on to the next one.

Usage: python3 tests/connect_fallback.py source/BitchX [--without-ssl] [--blocking]
Needs a build with --enable-ipv6; --blocking is for one without nonblocking
connects.  tests/fake_addresses.c is preloaded so that "fallback.test"
resolves to ::1 and then 127.0.0.1; all peers listen on loopback.
"""
import argparse
import atexit
import errno
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from compat import client_preload, compiler, preload_libs, report, require


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
parser.add_argument("--without-ssl", action="store_true")
parser.add_argument("--blocking", action="store_true")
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


class Client:
    def __init__(self, home, preload, cert=None, late_select=None,
                 late_select_env="BX_TEST_SELECT_DELAY_MS"):
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        env["LD_PRELOAD"] = client_preload(args.binary, preload)
        if late_select:
            env["LD_PRELOAD"] += ":" + str(late_select[0])
            env[late_select_env] = str(late_select[1])
        if cert:
            env["SSL_CERT_FILE"] = str(cert)
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-d", "-N", "-A", "-q", "review",
                                      "127.0.0.1:1"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        # A client left behind has lost its stdin; it does not exit by itself.
        atexit.register(self.reap)
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        self.send("/set auto_reconnect off")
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

    def wait(self, marker, seconds=8):
        marker = marker.encode()
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 seconds, marker.decode())
        if marker not in self.output:
            raise AssertionError(self.text())

    def echo(self, marker):
        self.send(f"/echo fb-{marker}")
        self.wait(f"fb-{marker}", 3)

    def text(self):
        return self.output[-6000:].decode(errors="replace")

    def close(self):
        if self.proc.poll() is None:
            self.send("/quit")
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise AssertionError("/quit stalled")
        self.reader.join(2)
        if self.proc.returncode != 0:
            raise AssertionError(self.text())
        require(b"ERROR: AddressSanitizer" not in self.output)
        require(b"runtime error:" not in self.output)


class Peer:
    """An IRC server on 127.0.0.1 only."""
    def __init__(self, context=None, port=0):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", port))
        self.listener.listen(1)
        self.listener.settimeout(15)
        self.port = self.listener.getsockname()[1]
        self.context = context
        self.registered = threading.Event()
        self.accepted = threading.Event()
        self.data = bytearray()
        self.error = None
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        conn = None
        try:
            conn, _ = self.listener.accept()
            self.accepted.set()
            conn.settimeout(15)
            if self.context:
                conn = self.context.wrap_socket(conn, server_side=True)
            while chunk := conn.recv(4096):
                self.data.extend(chunk)
                if b"USER " in self.data and not self.registered.is_set():
                    conn.sendall(b":fallback.test 001 review :Welcome\r\n"
                                 b":fallback.test 004 review fallback.test test-1 iow ovbnt\r\n"
                                 b":fallback.test 376 review :End of MOTD\r\n")
                    self.registered.set()
        except (OSError, ssl.SSLError) as exc:
            self.error = str(exc)
        finally:
            if conn:
                conn.close()

    def close(self):
        self.listener.close()


class Silent:
    """::1 on a given port with a full accept queue: a connect stays pending."""
    def __init__(self, port):
        self.listener = socket.socket(socket.AF_INET6)
        self.listener.bind(("::1", port))
        self.listener.listen(1)
        self.fillers = []
        for _ in range(8):
            sock = socket.socket(socket.AF_INET6)
            sock.setblocking(False)
            result = sock.connect_ex(("::1", port))
            require(result in (0, errno.EINPROGRESS, errno.EALREADY), result)
            self.fillers.append(sock)
        probe = socket.socket(socket.AF_INET6)
        probe.setblocking(False)
        result = probe.connect_ex(("::1", port))
        require(result == errno.EINPROGRESS, result)
        require(not select.select([], [probe], [], 0.25)[1], "accept queue was not full")
        self.fillers.append(probe)

    def close(self):
        for sock in self.fillers:
            sock.close()
        self.listener.close()


class LateIPv6Peer:
    """An IRC server on ::1 whose accept queue is full at first and is emptied
    after a delay: the client's connect then completes on its first SYN
    retransmission, about a second after it began."""
    def __init__(self, port, delay):
        self.silent = Silent(port)
        self.fillers = {sock.getsockname()[1] for sock in self.silent.fillers}
        self.registered = threading.Event()
        self.delay = delay
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        time.sleep(self.delay)
        self.silent.listener.settimeout(20)
        try:
            while True:
                conn, peer = self.silent.listener.accept()
                if peer[1] not in self.fillers:
                    break
                conn.close()
            conn.settimeout(20)
            data = b""
            while chunk := conn.recv(4096):
                data += chunk
                if b"USER " in data and not self.registered.is_set():
                    conn.sendall(b":fallback.test 001 review :Welcome\r\n"
                                 b":fallback.test 004 review fallback.test test-1 iow ovbnt\r\n"
                                 b":fallback.test 376 review :End of MOTD\r\n")
                    self.registered.set()
        except OSError:
            pass

    def close(self):
        self.silent.close()


def peer_with_silent_ipv6(context=None):
    while True:
        peer = Peer(context)
        try:
            return peer, Silent(peer.port)
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
            peer.close()


def make_cert(directory, name):
    cert, key = directory / f"{name}.pem", directory / f"{name}.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return cert, context


with tempfile.TemporaryDirectory(prefix="bitchx-fallback-") as td:
    root = Path(td)
    # Both are settled without the fixture: where they hold, it must build.
    try:
        with socket.socket(socket.AF_INET6) as probe:
            probe.bind(("::1", 0))
    except OSError:
        report("SKIP", "this host has no ::1")
        sys.exit(77)
    libs = preload_libs(root)
    if libs is None:
        report("SKIP", "LD_PRELOAD does not work here")
        sys.exit(77)
    preload = root / "fake-addresses.so"
    subprocess.run(compiler() + ["-shared", "-fPIC",
                                 str(Path(__file__).with_name("fake_addresses.c")),
                                 "-o", str(preload)] + libs, check=True)

    # ::1 refuses, 127.0.0.1 answers.
    peer = Peer()
    c = Client(root / "refused", preload)
    c.send(f"/server fallback.test:{peer.port}")
    if not peer.registered.wait(8):
        raise AssertionError(c.text())
    c.wait("Welcome")
    if b"Unable to connect" in c.output:
        raise AssertionError(c.text())
    c.close()
    peer.close()
    print("PASS name with ::1 and 127.0.0.1 reaches a server that listens on 127.0.0.1 only")

    # ::1 does not answer.  It gets half of CONNECT_TIMEOUT, then 127.0.0.1
    # is tried; input keeps working while the first address is pending.
    peer, silent = peer_with_silent_ipv6()
    c = Client(root / "silent", preload)
    c.send("/set connect_timeout 6")
    start = time.monotonic()
    c.send(f"/server fallback.test:{peer.port}")
    if not args.blocking:
        c.wait(f"Connecting to port {peer.port}")
        c.echo("pending-responsive")
    require(not peer.accepted.wait(1.5), "127.0.0.1 was tried before ::1 had its share")
    if not peer.registered.wait(4):
        raise AssertionError(c.text())
    if not (2.5 < time.monotonic() - start < 5.5):
        raise AssertionError(time.monotonic() - start)
    if b"Unable to connect" in c.output:
        raise AssertionError(c.text())
    c.close()
    peer.close()
    silent.close()
    print("PASS silent ::1 gets a share of CONNECT_TIMEOUT, then 127.0.0.1 is tried")

    # CONNECT_TIMEOUT 1 with two addresses: each gets half a second, not
    # the first all of it in whole seconds.
    peer, silent = peer_with_silent_ipv6()
    c = Client(root / "short", preload)
    c.send("/set connect_timeout 1")
    c.send(f"/server fallback.test:{peer.port}")
    if not peer.registered.wait(4):
        raise AssertionError(c.text())
    if b"Unable to connect" in c.output:
        raise AssertionError(c.text())
    c.close()
    peer.close()
    silent.close()
    print("PASS CONNECT_TIMEOUT 1 is shared in fractions of a second")

    if not args.blocking:
        # The untried addresses belong to a server list entry.  Deleting an
        # entry before it moves the pending one down a slot; its addresses
        # must move with it.
        peer, silent = peer_with_silent_ipv6()
        c = Client(root / "shifted", preload)
        c.send("/set connect_timeout 6")
        c.send(f"/server fallback.test:{peer.port}")
        c.wait(f"Connecting to port {peer.port}")
        c.send("/server -DELETE 0")
        c.echo("deleted")
        if not peer.registered.wait(5):
            raise AssertionError(c.text())
        if b"Unable to connect" in c.output:
            raise AssertionError(c.text())
        c.close()
        peer.close()
        silent.close()
        print("PASS untried addresses follow their server when the list shifts")

    # Nothing answers on either address: one failure, reported once.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    c = Client(root / "closed", preload)
    c.send(f"/server fallback.test:{port}")
    c.wait(f"Unable to connect to port {port} of server fallback.test: Connection refused")
    c.echo("closed-done")
    if c.output.count(b"Unable to connect to port") != 1:
        raise AssertionError(c.text())
    c.close()
    print("PASS refusal on every address is one failed attempt")

    if not args.blocking:
        # With buffered input waiting, new_select() returns without asking
        # select(), and a pending connect looks writable although it is
        # not.  For three seconds every select() behaves that way here;
        # ::1 must still give way when its two seconds are up.
        early_select = root / "early-select.so"
        subprocess.run(compiler() + ["-shared", "-fPIC",
                                     str(Path(__file__).with_name("early_select.c")),
                                     "-o", str(early_select)] + libs, check=True)
        peer, silent = peer_with_silent_ipv6()
        c = Client(root / "early", preload, late_select=(early_select, 3000),
                   late_select_env="BX_TEST_EARLY_SELECT_MS")
        c.send("/set connect_timeout 4")
        c.send(f"/server fallback.test:{peer.port}")
        c.wait(f"Connecting to port {peer.port}")
        start = time.monotonic()
        accepted = peer.accepted.wait(4)
        elapsed = time.monotonic() - start
        if not accepted:
            raise AssertionError(c.text())
        require(elapsed < 2.6, elapsed)
        if not peer.registered.wait(4):
            raise AssertionError(c.text())
        c.close()
        peer.close()
        silent.close()
        print("PASS a pending address gives way on time when select() is not asked")

    if not args.blocking:
        # The first select() that reports a writable socket returns five
        # seconds late, so the client sees what happened to ::1 only after
        # that address has used up its share of CONNECT_TIMEOUT.
        late_select = root / "slow-select.so"
        subprocess.run(compiler() + ["-shared", "-fPIC",
                                     str(Path(__file__).with_name("slow_select.c")),
                                     "-o", str(late_select)] + libs, check=True)

        # ::1 connected in time: it is kept, 127.0.0.1 is never contacted.
        while True:
            peer = Peer()
            try:
                late = LateIPv6Peer(peer.port, 0.3)
                break
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                peer.close()
        c = Client(root / "late-connected", preload, late_select=(late_select, 5000))
        c.send("/set connect_timeout 8")
        c.send(f"/server fallback.test:{peer.port}")
        if not late.registered.wait(12):
            raise AssertionError(c.text())
        c.wait("Welcome")
        require(not peer.accepted.is_set(), "a connected first address was thrown away")
        if b"Unable to connect" in c.output or b"Connection closed" in c.output:
            raise AssertionError(c.text())
        c.close()
        peer.close()
        late.close()
        print("PASS an address that connected is kept although its share ran out before the client looked")

        # ::1 refused in time: 127.0.0.1 is tried and is not disturbed by
        # what select() said about the socket it replaces.
        peer = Peer()
        c = Client(root / "late-refused", preload, late_select=(late_select, 5000))
        c.send("/set connect_timeout 8")
        c.send(f"/server fallback.test:{peer.port}")
        if not peer.registered.wait(12):
            raise AssertionError(c.text())
        c.wait("Welcome")
        c.echo("late-refused-done")
        if b"Unable to connect" in c.output or b"Connection closed" in c.output:
            raise AssertionError(c.text())
        c.close()
        peer.close()
        print("PASS a refusal seen late moves to the next address and leaves it alone")

    if not args.without_ssl:
        # The certificate is checked against the name asked for, on whichever
        # address answered.
        cert, context = make_cert(root, "fallback.test")
        peer = Peer(context)
        c = Client(root / "tls", preload, cert)
        c.send(f"/server fallback.test:+{peer.port}")
        if not peer.registered.wait(8):
            raise AssertionError((peer.error, c.text()))
        c.wait("SSL server fallback.test connected")
        c.close()
        peer.close()
        print("PASS TLS after fallback verifies the requested name")

        cert, context = make_cert(root, "other.test")
        peer = Peer(context)
        c = Client(root / "tls-wrong", preload, cert)
        c.send(f"/server fallback.test:+{peer.port}")
        if not peer.accepted.wait(8):
            raise AssertionError(c.text())
        c.wait(f"TLS: refusing fallback.test:{peer.port}: ")
        # the reason's spelling depends on the OpenSSL version; this hint
        # follows a hostname mismatch only
        c.wait("TLS: fallback.test may be a round-robin name")
        c.echo("tls-wrong-done")
        if peer.registered.is_set() or b"USER " in peer.data:
            raise AssertionError(c.text())
        if b"SSL server fallback.test connected" in c.output:
            raise AssertionError(c.text())
        c.close()
        peer.close()
        print("PASS TLS after fallback refuses a certificate for another name")
