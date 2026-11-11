#!/usr/bin/env python3
"""DCC CHAT over TLS (/dcc chat -ssl) against loopback peers.

Usage: python3 tests/dcc_tls.py /absolute/path/to/BitchX [case ...]
For --with-ssl builds.  Imports Client from network_regression.  The peers
are this script: they stall, send garbage, or speak TLS with anonymous
Diffie-Hellman.  OpenSSL refuses anonymous ciphers above security level 0,
so the cases that need a handshake to succeed give the client an OpenSSL
configuration of their own that lowers it; the others use the system's.
"""
import os
from pathlib import Path
import re
import threading
import resource
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import warnings

from compat import compiler, cpu_seconds, preload_libs, report
import network_regression
from network_regression import Client  # consumes binary path from argv

DEADLINE = 3        # CONNECT_TIMEOUT for the handshake, in seconds
RESPONSIVE = 2.0    # the client must answer a PING and input within this
WORK = tempfile.TemporaryDirectory(prefix="bitchx-dcc-tls-")
WORKDIR = Path(WORK.name)


def openssl_conf():
    """An OpenSSL configuration at security level 0, nothing else changed."""
    conf = WORKDIR / "seclevel0.cnf"
    if not conf.exists():
        conf.write_text("openssl_conf = default_conf\n"
                        "[default_conf]\nssl_conf = ssl_sect\n"
                        "[ssl_sect]\nsystem_default = system_default_sect\n"
                        "[system_default_sect]\nCipherString = DEFAULT:@SECLEVEL=0\n")
    return conf


def adh_context(maximum=None):
    """A TLS server context for anonymous DH, as /dcc chat -ssl uses."""
    params = WORKDIR / "dh.pem"
    if not params.exists():
        subprocess.run(["openssl", "genpkey", "-genparam", "-algorithm", "DH",
                        "-pkeyopt", "group:ffdhe2048", "-out", str(params)],
                       check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers("ADH:@SECLEVEL=0")
    context.load_dh_params(str(params))
    if maximum:
        context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        context.maximum_version = maximum
    return context


def preload(source, extra=()):
    """LD_PRELOAD value for the interposer built from source, or None where
    interposing does not work (decided with a trivial interposer)."""
    libs = preload_libs(WORKDIR)
    if libs is None:
        return None
    lib = WORKDIR / (Path(source).stem + ".so")
    subprocess.run(compiler() + ["-shared", "-fPIC", str(Path(__file__).with_name(source)),
                                 "-o", str(lib)] + libs + list(extra), check=True)
    # ASan's runtime must stay first; a client without it needs no ldd.
    linked = ""
    if shutil.which("ldd"):
        linked = subprocess.run(["ldd", network_regression.BINARY], check=True,
                                capture_output=True, text=True).stdout
    asan = next((line.split("=>", 1)[1].strip().split()[0] for line in linked.splitlines()
                 if "libasan.so" in line and "=>" in line), None)
    return ":".join(part for part in (asan, str(lib)) if part)


class TLSPeer:
    """Memory BIOs let the test hold back part of an encrypted record."""
    def __init__(self, conn, context):
        self.conn = conn
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.call(self.tls.do_handshake)

    def call(self, operation, *args):
        while True:
            try:
                result = operation(*args)
                self.flush()
                return result
            except ssl.SSLWantReadError:
                self.flush()
                data = self.conn.recv(16384)
                assert data, "client closed during a TLS operation"
                self.incoming.write(data)
            except ssl.SSLError:
                self.flush()    # the alert that says why
                raise

    def flush(self):
        if self.outgoing.pending:
            self.conn.sendall(self.outgoing.read())

    def read_until(self, marker):
        got = b""
        while marker not in got:
            got += self.call(self.tls.read, 16384)
        return got


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, (needle, c.output[-2500:].decode(errors="replace"))
        time.sleep(0.02)


def responsive(c, marker):
    """A server PING and a typed command are both handled, promptly."""
    start = time.monotonic()
    c.barrier(marker)
    took = time.monotonic() - start
    assert took < RESPONSIVE, f"client took {took:.1f}s to answer"


def closed_by_client(sock, timeout=4):
    """True if the client closed its end of the connection."""
    sock.settimeout(timeout)
    try:
        while sock.recv(65536):
            pass
    except ConnectionResetError:
        pass
    except socket.timeout:
        return False
    return True


def finish(c):
    c.close()
    assert c.process.returncode == 0, (c.process.returncode, c.output[-2500:])
    assert b"ERROR: AddressSanitizer" not in c.output
    assert b"runtime error:" not in c.output


def start_client(env=None):
    saved = dict(os.environ)
    os.environ.update(env or {})
    try:
        c = Client()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    c.command(f"/set CONNECT_TIMEOUT {DEADLINE}")
    c.command("/on ^DCC_CONNECT * {echo $toupper(dcc-connected) $*}")
    c.barrier("dcc-tls-ready")
    return c


def we_offer(c, nick="peer"):
    """/dcc chat -ssl: the client listens; return a socket connected to it."""
    c.command(f"/dcc chat -ssl {nick}")
    offer = c.wait_wire(lambda l: b"DCC CHAT " in l)
    port = int(offer.rstrip(b"\x01").split()[-1])
    return socket.create_connection(("127.0.0.1", port), timeout=5)


def we_accept(c, rcvbuf=None, nick="peer", before=None):
    """A chat offer from the peer, taken with /dcc chat -ssl: the client
    connects; return the peer's end.  before() runs just before the client
    is told to connect."""
    listener = socket.socket()
    try:
        if rcvbuf:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.send(f":{nick}!u@h PRIVMSG bxreview :\x01DCC CHAT chat 2130706433 {port}\x01\r\n".encode())
        c.barrier("offer-seen")
        if before:
            before()
        c.command(f"/dcc chat -ssl {nick}")
        conn, _ = listener.accept()
        return conn
    finally:
        listener.close()


def no_active_chat(c, marker):
    start = len(c.output)
    c.command("/msg =peer must-not-be-sent")
    c.barrier(marker)
    after = bytes(c.output[start:])
    assert b"No DCC CHAT connection open to peer" in after or b"No active" in after, after


def stall(direction):
    """A peer that completes TCP and then sends nothing."""
    c = start_client()
    peer = None
    try:
        began = time.monotonic()
        peer = we_offer(c) if direction == "offer" else we_accept(c)
        if direction == "accept":
            # The client hello is sent at once.
            peer.settimeout(5)
            assert peer.recv(5)[:1] == b"\x16", "no TLS handshake record"
        cpu = cpu_seconds(c.process.pid)
        responsive(c, f"stalled-{direction}")
        wait_output(c, b"TLS handshake timed out", DEADLINE + 3)
        took = time.monotonic() - began
        assert DEADLINE - 1 <= took <= DEADLINE + 3, f"dropped after {took:.1f}s"
        assert cpu_seconds(c.process.pid) - cpu < 1.0, "client was busy while waiting"
        assert closed_by_client(peer), "socket left open after the deadline"
        assert b"DCC-CONNECTED" not in c.output
        no_active_chat(c, f"stall-{direction}-gone")
        print(f"PASS stalled TLS peer ({direction}): client responsive, DCC dropped after {took:.1f}s",
              flush=True)
    finally:
        if peer:
            peer.close()
        finish(c)


def garbage(direction):
    """A peer that sends something that is not a TLS handshake."""
    c = start_client()
    peer = None
    try:
        peer = we_offer(c) if direction == "offer" else we_accept(c)
        peer.sendall(b"NOTICE peer :this is not TLS\r\n" * 4)
        wait_output(c, b"TLS handshake failed", 5)
        responsive(c, f"garbage-{direction}")
        assert closed_by_client(peer), "socket left open after a failed handshake"
        assert b"DCC-CONNECTED" not in c.output
        no_active_chat(c, f"garbage-{direction}-gone")
        print(f"PASS non-TLS peer ({direction}): DCC closed", flush=True)
    finally:
        if peer:
            peer.close()
        finish(c)


def setup_failure(direction, interposer="force_ssl_new_failure.c"):
    """OpenSSL cannot create the connection object (SSL_new() fails), or,
    with force_tls_ctx_failure.c, cannot set the context's minimum version."""
    library = preload(interposer)
    if library is None:
        report("SKIP", f"TLS setup failure ({direction}, {interposer}): LD_PRELOAD does not work here")
        return
    c = start_client({"LD_PRELOAD": library})
    peer = None
    try:
        peer = we_offer(c) if direction == "offer" else we_accept(c)
        wait_output(c, b"could not start TLS", 5)
        responsive(c, f"setup-failure-{direction}")
        assert closed_by_client(peer), "socket left open after a failed setup"
        assert b"DCC-CONNECTED" not in c.output
        no_active_chat(c, f"setup-failure-{direction}-gone")
        print(f"PASS failed TLS setup ({direction}, {interposer}): DCC closed", flush=True)
    finally:
        if peer:
            peer.close()
        finish(c)


def round_trip():
    """A chat in both directions over TLS, and a record that arrives in pieces."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        conn = we_accept(c)
        conn.settimeout(5)
        peer = TLSPeer(conn, adh_context())
        assert peer.tls.version() == "TLSv1.2", peer.tls.version()
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        peer.call(peer.tls.write, b"hello-from-peer\n")
        wait_output(c, b"hello-from-peer")
        c.command("/msg =peer hello-to-peer")
        assert b"hello-to-peer\n" in peer.read_until(b"\n")
        # With one byte of a record in hand, SSL_read must yield to input.
        peer.tls.write(b"piecewise-line\n")
        record = peer.outgoing.read()
        conn.sendall(record[:1])
        time.sleep(0.2)
        responsive(c, "partial-record")
        conn.sendall(record[1:])
        wait_output(c, b"piecewise-line")
        print(f"PASS DCC CHAT round trip over {peer.tls.version()} {peer.tls.cipher()[0]}",
              flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def not_reading():
    """The peer stops reading.  Once the socket takes no more, the line is
    reported as not sent and the chat closed, without blocking or spinning."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        conn = we_accept(c, rcvbuf=4096)
        conn.settimeout(5)
        TLSPeer(conn, adh_context())
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        filler = "x" * 400
        for batch in range(40):
            for i in range(250):
                c.command(f"/msg =peer {batch:02d}{i:03d}{filler}")
            c.barrier(f"batch-{batch}")
            if b"not sent: write failed, connection closed" in c.output:
                break
        else:
            raise AssertionError("4 MB written to a peer that does not read")
        cpu = cpu_seconds(c.process.pid)
        time.sleep(1)
        assert cpu_seconds(c.process.pid) - cpu < 0.5, "client busy after closing the chat"
        responsive(c, "not-reading")
        no_active_chat(c, "not-reading-gone")
        assert closed_by_client(conn), "socket left open after the failed write"
        print(f"PASS peer that stops reading: chat closed after {batch + 1} batches", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def old_version():
    """A peer that speaks TLS 1.1 at most is refused, as servers are.
    The client's OpenSSL configuration here sets no minimum version."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        conn = we_accept(c)
        conn.settimeout(5)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context = adh_context(maximum=ssl.TLSVersion.TLSv1_1)
        try:
            peer = TLSPeer(conn, context)
        except (ssl.SSLError, OSError, AssertionError):
            pass        # refused, or the client closed the connection
        else:
            raise AssertionError(f"handshake completed with {peer.tls.version()}")
        wait_output(c, b"TLS handshake failed", 5)
        responsive(c, "old-version")
        assert b"DCC-CONNECTED" not in c.output
        print("PASS TLS 1.1 DCC peer refused", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def late_flight():
    """The peer's last handshake flight arrives while the client is busy
    past the deadline.  When the client gets to it, the deadline has
    passed: the handshake must not complete."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        conn = we_accept(c)
        conn.settimeout(5)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = adh_context().wrap_bio(incoming, outgoing, server_side=True)
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                if outgoing.pending:
                    conn.sendall(outgoing.read())
                data = conn.recv(16384)
                assert data, "client closed during the handshake"
                incoming.write(data)
        final = outgoing.read()     # our Finished, held back
        # The client serves stdin before sockets.  While it sleeps through
        # the first command, the flight and a second, longer sleep arrive
        # together; the socket is served after that sleep, past the deadline.
        c.command("/usleep 1000000")
        time.sleep(0.3)
        conn.sendall(final)
        c.command(f"/usleep {(DEADLINE + 1) * 1000000}")
        wait_output(c, b"TLS handshake timed out", DEADLINE + 6)
        assert b"DCC-CONNECTED" not in c.output, "handshake completed after the deadline"
        assert closed_by_client(conn), "socket left open after the deadline"
        print("PASS late final flight: handshake not completed after the deadline", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def teardown_frees():
    """Every way a DCC over TLS ends frees its SSL and SSL_CTX: a close
    while the handshake runs, a failed handshake, a peer that hangs up, a
    /dcc close, and a failed write.  An interposer counts the live objects
    (OpenSSL's ex_data callbacks run when an object is really freed)."""
    library = preload("tls_object_count.c", ["-lcrypto"])
    if library is None:
        report("SKIP", "TLS object counts: LD_PRELOAD does not work here")
        return
    counts = WORKDIR / "tls-count"
    c = start_client({"LD_PRELOAD": library, "BX_TEST_TLS_COUNT": str(counts),
                      "OPENSSL_CONF": str(openssl_conf())})

    def live():
        return tuple(int(n) for n in counts.read_text().split())

    def all_freed(what):
        end = time.monotonic() + 3
        while live() != (0, 0):
            assert time.monotonic() < end, f"{what}: {live()} SSL, SSL_CTX still live"
            time.sleep(0.05)

    def established(rcvbuf=None):
        conn = we_accept(c, rcvbuf=rcvbuf)
        conn.settimeout(5)
        TLSPeer(conn, adh_context())
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        return conn

    peer = None
    try:
        assert live() == (0, 0), live()
        for cycle in range(3):
            peer = we_offer(c)
            c.barrier(f"pending-{cycle}")
            assert live() == (1, 1), live()
            c.command("/dcc close chat peer")
            assert closed_by_client(peer), "socket left open after /dcc close"
            all_freed("/dcc close while the handshake ran")
            peer.close()

            peer = we_accept(c)
            peer.sendall(b"not TLS\r\n")
            wait_output(c, b"TLS handshake failed")
            all_freed("failed handshake")
            peer.close()

            peer = established()
            peer.close()
            all_freed("peer hung up")

            peer = established()
            c.command("/dcc close chat peer")
            assert closed_by_client(peer), "socket left open after /dcc close"
            all_freed("/dcc close of an established chat")
            peer.close()
            peer = None
            c.barrier(f"round-{cycle}")
            assert b"TLS handshake timed out" not in c.output, "a stale deadline timer fired"
            c.output.clear()        # the next round looks for the same lines
        peer = established(rcvbuf=4096)
        for batch in range(40):
            for i in range(250):
                c.command(f"/msg =peer {batch:02d}{i:03d}{'x' * 400}")
            c.barrier(f"fill-{batch}")
            if b"not sent: write failed, connection closed" in c.output:
                break
        else:
            raise AssertionError("4 MB written to a peer that does not read")
        all_freed("failed write")
        # The deadline timers of the closed handshakes find nothing to do.
        time.sleep(DEADLINE)
        responsive(c, "teardown-done")
        assert b"TLS handshake timed out" not in c.output
        print("PASS SSL and SSL_CTX freed on every DCC teardown (3 rounds)", flush=True)
    finally:
        if peer:
            peer.close()
        finish(c)


def offer_and_connect(c, kind, nick):
    """/dcc <kind> <nick> without TLS; return a socket connected to it."""
    c.command(f"/dcc {kind} {nick}")
    offer = c.wait_wire(lambda l: l.startswith(f"PRIVMSG {nick} :\x01DCC ".encode()))
    port = int(offer.rstrip(b"\x01").split()[-1])
    return socket.create_connection(("127.0.0.1", port), timeout=5)


def read_until(sock, marker, got=b""):
    sock.settimeout(5)
    while marker not in got:
        block = sock.recv(65536)
        assert block, (marker, got)
        got += block
    return got


def silent(sock, seconds=1.0):
    """Nothing arrives on sock for a while (and it is not closed)."""
    sock.settimeout(seconds)
    try:
        data = sock.recv(65536)
    except socket.timeout:
        return True
    raise AssertionError(f"received {data!r}")


def pending_writers():
    """Nothing is written to a CHAT or BOT whose TLS handshake is running:
    not a /msg, not /csay, not the "whom" that a partyline user's .whom
    sends to every bot."""
    c = start_client()
    socks = []
    try:
        c.command("/dcc bot -ssl peerbot")
        offer = c.wait_wire(lambda l: l.startswith(b"PRIVMSG peerbot :\x01DCC "))
        port = int(offer.rstrip(b"\x01").split()[-1])
        bot = socket.create_connection(("127.0.0.1", port), timeout=5)
        socks.append(bot)
        chat = we_offer(c)
        socks.append(chat)
        c.barrier("both-pending")
        party = offer_and_connect(c, "chat", "peerc")
        socks.append(party)
        party.sendall(b".chat\n")
        read_until(party, b"TwilightZone")
        party.sendall(b".whom\n")
        read_until(party, b"peerc")
        start = len(c.output)
        c.command("/msg =peer early-line")
        c.command("/csay early-csay")
        c.barrier("writes-tried")
        after = bytes(c.output[start:])
        assert b"No DCC CHAT connection open to peer" in after or b"No active" in after, after
        silent(bot)
        silent(chat)
        print("PASS nothing written to a CHAT or BOT while its handshake runs", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def established_writers():
    """Bot-link and partyline output to a TLS BOT or CHAT goes through TLS.
    The peers decrypt everything they get; a plaintext line in the stream
    would fail."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    socks = []
    try:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.send(f":peerbot!u@h PRIVMSG bxreview :\x01DCC BOT chat 2130706433 {port}\x01\r\n".encode())
        c.barrier("bot-offer-seen")
        c.command("/dcc bot -ssl peerbot")
        conn, _ = listener.accept()
        listener.close()
        socks.append(conn)
        conn.settimeout(5)
        bot = TLSPeer(conn, adh_context())
        wait_output(c, b"DCC-CONNECTED peerbot BOT")

        conn2 = we_accept(c)
        socks.append(conn2)
        conn2.settimeout(5)
        chat = TLSPeer(conn2, adh_context())
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        chat.call(chat.tls.write, b".chat\n")
        assert b"TwilightZone" in chat.read_until(b"TwilightZone")
        assert b"join bxreview peer 0" in bot.read_until(b"join bxreview peer 0")

        party = offer_and_connect(c, "chat", "peerc")
        socks.append(party)
        party.sendall(b".chat\n")
        read_until(party, b"TwilightZone")
        assert b"peerc" in chat.read_until(b"peerc")      # chanout_but()
        party.sendall(b".whom\n")
        assert b"whom" in bot.read_until(b"whom ")       # dcc_printf()
        c.command("/csay csay-text")
        assert b"csay-text" in bot.read_until(b"csay-text")
        assert b"csay-text" in chat.read_until(b"csay-text")
        print("PASS bot-link and partyline output to TLS links is encrypted", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def handshake_write_blocked():
    """The socket will not take our second handshake flight (EAGAIN): the
    DCC is closed at once, not left to spin or wait for the deadline."""
    library = preload("dcc_write_fault.c")
    if library is None:
        report("SKIP", "handshake EAGAIN: LD_PRELOAD does not work here")
        return
    # Records of our second flight start 16 03 03; the client hello's
    # record starts 16 03 01.
    c = start_client({"LD_PRELOAD": library, "BX_TEST_SOCKET_WRITE_FAULT": "\x16\x03\x03",
                      "OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        began = time.monotonic()
        conn = we_accept(c)
        conn.settimeout(5)
        cpu = cpu_seconds(c.process.pid)
        try:
            TLSPeer(conn, adh_context())
        except (ssl.SSLError, OSError, AssertionError):
            pass
        else:
            raise AssertionError("handshake completed")
        wait_output(c, b"TLS handshake failed", DEADLINE + 3)
        took = time.monotonic() - began
        assert took < DEADLINE - 1, f"closed only after {took:.1f}s"
        assert cpu_seconds(c.process.pid) - cpu < 1.0, "client was busy"
        responsive(c, "write-blocked")
        no_active_chat(c, "write-blocked-gone")
        print(f"PASS handshake write that would block: DCC closed after {took:.1f}s", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def drip():
    """A peer that sends its client hello one byte at a time.  The
    deadline counts from the start; bytes do not extend it."""
    hello_bio = ssl.MemoryBIO()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    tls = context.wrap_bio(ssl.MemoryBIO(), hello_bio)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = hello_bio.read()
    c = start_client()
    peer = None
    stop = threading.Event()
    try:
        began = time.monotonic()
        peer = we_offer(c)

        def dribble():
            for byte in hello:
                if stop.wait(0.3):
                    return
                try:
                    peer.sendall(bytes([byte]))
                except OSError:
                    return
        writer = threading.Thread(target=dribble, daemon=True)
        writer.start()
        cpu = cpu_seconds(c.process.pid)
        responsive(c, "dripping")
        wait_output(c, b"TLS handshake timed out", DEADLINE + 3)
        took = time.monotonic() - began
        assert took <= DEADLINE + 1.5, f"dropped after {took:.1f}s"
        assert cpu_seconds(c.process.pid) - cpu < 1.0, "client was busy"
        stop.set()
        writer.join(2)
        assert closed_by_client(peer)
        print(f"PASS dripping peer dropped after {took:.1f}s", flush=True)
    finally:
        stop.set()
        if peer:
            peer.close()
        finish(c)


def client_fd(pid, port):
    """The client's descriptor for its TCP connection to 127.0.0.1:port."""
    inodes = set()
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if int(fields[2].split(":")[1], 16) == port:
            inodes.add(fields[9])
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            link = os.readlink(fd)
        except OSError:
            continue
        if re.fullmatch(r"socket:\[(\d+)\]", link) and link[8:-1] in inodes:
            return int(fd.name)
    raise AssertionError(f"no descriptor for port {port}")


def reused_descriptor():
    """The deadline timer of a closed DCC fires while another DCC in its
    handshake has the same descriptor; that one keeps its own deadline."""
    if not Path("/proc/net/tcp").exists():
        report("SKIP", "reused descriptor: needs Linux /proc to see descriptors")
        return
    c = start_client()
    first = second = None
    try:
        first_began = time.monotonic()
        first = we_accept(c)
        fd = client_fd(c.process.pid, first.getsockname()[1])
        c.command("/dcc close chat peer")
        assert closed_by_client(first)
        # The first timer fires about 1 s into the second handshake.  Socket
        # deadlines are whole seconds, so the second may end up to 1 s
        # before its DEADLINE, but not as early as that.
        time.sleep(max(0.0, first_began + DEADLINE - 1.2 - time.monotonic()))
        began = time.monotonic()
        second = we_accept(c, nick="peer2")
        assert client_fd(c.process.pid, second.getsockname()[1]) == fd, "descriptor not reused"
        wait_output(c, b"TLS handshake timed out", DEADLINE + 3)
        took = time.monotonic() - began
        assert took >= DEADLINE - 1.3, f"second DCC dropped by the first one's timer after {took:.1f}s"
        assert c.output.count(b"TLS handshake timed out") == 1
        print(f"PASS a stale deadline timer leaves a reused descriptor alone ({took:.1f}s)", flush=True)
    finally:
        for sock in (first, second):
            if sock:
                sock.close()
        finish(c)


def script_writes():
    """$writesocket() names a raw descriptor.  For a DCC whose handshake
    runs it writes nothing; for an established DCC over TLS it encrypts."""
    if not Path("/proc/net/tcp").exists():
        report("SKIP", "script writes: needs Linux /proc to find the descriptor")
        return
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    socks = []

    def writesocket(fd, text, marker):
        start = len(c.output)
        c.command(f"/eval echo WS-RESULT $writesocket({fd} {text})")
        c.barrier(marker)
        found = re.search(rb"WS-RESULT (-?\d+)", bytes(c.output[start:]))
        assert found, c.output[start:]
        return int(found.group(1))

    try:
        pending = we_offer(c)
        socks.append(pending)
        c.barrier("script-pending")
        fd = client_fd(c.process.pid, pending.getsockname()[1])
        assert writesocket(fd, "plain-injected", "script-pending-write") == -1
        silent(pending)

        conn = we_accept(c, nick="peer2")
        socks.append(conn)
        conn.settimeout(5)
        chat = TLSPeer(conn, adh_context())
        wait_output(c, b"DCC-CONNECTED peer2 CHAT")
        fd = client_fd(c.process.pid, conn.getsockname()[1])
        assert writesocket(fd, "script-line", "script-established-write") > 0
        assert b"script-line\r\n" in chat.read_until(b"script-line\r\n")
        print("PASS $writesocket() refuses a handshake and encrypts on TLS", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def hook_reopens():
    """A WINDOW hook on the failure message closes the DCC and opens
    sockets, which can get the DCC's descriptor; none of them may be
    closed when the hook returns."""
    others = socket.socket()
    others.bind(("127.0.0.1", 0))
    others.listen(4)
    others.settimeout(5)
    port = others.getsockname()[1]
    c = start_client()
    peer = None
    accepted = []
    try:
        opens = " ".join([f"$opensocket(127.0.0.1 {port})"] * 3)
        c.command('/^on ^WINDOW "*TLS handshake failed*" '
                  "{dcc close chat peer;echo HOOK-FDS " + opens + "}")
        peer = we_offer(c)
        peer.sendall(b"not TLS\r\n")
        wait_output(c, b"HOOK-FDS ")
        c.barrier("hook-ran")
        fds = re.search(rb"HOOK-FDS (-?\d+) (-?\d+) (-?\d+)", c.output)
        assert fds, c.output[-1500:]
        fds = [int(fd) for fd in fds.groups()]
        assert min(fds) > 0, fds
        for _ in fds:
            conn, _ = others.accept()
            accepted.append(conn)
        for conn in accepted:
            silent(conn, 0.5)
        for fd in fds:
            c.command(f"/eval echo CLOSED $closesocket({fd})")
        c.barrier("hook-closed")
        for conn in accepted:
            assert closed_by_client(conn), fds
        print(f"PASS failure hook's sockets survive ({fds})", flush=True)
    finally:
        for sock in accepted + [peer, others]:
            if sock:
                sock.close()
        finish(c)


def bot_not_reading():
    """A TLS BOT link that stops reading: when a bot-link write fails, the
    link is shut down and closed, not left to fail every later line."""
    c = start_client({"OPENSSL_CONF": str(openssl_conf())})
    conn = None
    try:
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.send(f":peerbot!u@h PRIVMSG bxreview :\x01DCC BOT chat 2130706433 {port}\x01\r\n".encode())
        c.barrier("bot-offer-seen")
        c.command("/on ^DCC_LOST * {echo $toupper(dcc-lost) $*}")
        c.command("/dcc bot -ssl peerbot")
        conn, _ = listener.accept()
        listener.close()
        conn.settimeout(5)
        TLSPeer(conn, adh_context())
        wait_output(c, b"DCC-CONNECTED peerbot BOT")
        for batch in range(40):
            for i in range(250):
                c.command(f"/csay {batch:02d}{i:03d}{'x' * 400}")
            c.barrier(f"csay-{batch}")
            if b"DCC-LOST peerbot" in c.output:
                break
        else:
            raise AssertionError("4 MB written to a bot that does not read")
        responsive(c, "bot-not-reading")
        assert closed_by_client(conn)
        print(f"PASS bot link that stops reading closed after {batch + 1} batches", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def open_files(pid, directory):
    """Descriptors of the client that are open on files in directory."""
    found = []
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith(str(directory) + "/"):
            found.append((int(fd.name), target))
    return found


def high_descriptor():
    """The connected socket's descriptor is too high for select(): the
    socket cannot be registered, so TLS must not be started on it.  An
    automatic GET has opened its file by then; that must be closed too."""
    library = preload("force_high_fd.c")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if library is None:
        report("SKIP", "high descriptor: LD_PRELOAD does not work here")
        return
    if hard != resource.RLIM_INFINITY and hard < 1100:
        report("SKIP", f"high descriptor: open file limit {hard} is below FD_SETSIZE")
        return
    flag = WORKDIR / "high-fd"
    resource.setrlimit(resource.RLIMIT_NOFILE, (2048 if hard == resource.RLIM_INFINITY else min(hard, 2048), hard))
    try:
        c = start_client({"LD_PRELOAD": library, "BX_TEST_HIGH_FD_FLAG": str(flag)})
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    peer = None
    try:
        peer = we_accept(c, before=flag.touch)
        flag.unlink()
        wait_output(c, b"File descriptor limit reached", 5)
        responsive(c, "high-descriptor")
        assert closed_by_client(peer), "socket left open"
        no_active_chat(c, "high-descriptor-gone")
        peer.close()
        peer = None

        if not Path(f"/proc/{c.process.pid}/fd").exists():
            report("SKIP", "high descriptor, file offer: needs Linux /proc to see descriptors")
            return
        c.command(f"/set DCC_DLDIR {c.path}")
        c.command("/set DCC_AUTOGET ON")
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.barrier("autoget-on")
        flag.touch()
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC SEND high.bin 2130706433 {port} 10\x01\r\n".encode())
        c.barrier("file-offer")
        flag.unlink()
        peer, _ = listener.accept()
        listener.close()
        assert closed_by_client(peer), "socket left open"
        responsive(c, "high-descriptor-file")
        assert (c.path / "high.bin").exists(), "the download file was not opened"
        left = open_files(c.process.pid, c.path)
        assert not left, f"download file left open: {left}"
        print("PASS socket that cannot be registered: offer dropped, download file closed", flush=True)
    finally:
        if flag.exists():
            flag.unlink()
        if peer:
            peer.close()
        finish(c)


CASES = {
    "stall-offer": lambda: stall("offer"),
    "stall-accept": lambda: stall("accept"),
    "garbage-offer": lambda: garbage("offer"),
    "garbage-accept": lambda: garbage("accept"),
    "setup-failure-offer": lambda: setup_failure("offer"),
    "setup-failure-accept": lambda: setup_failure("accept"),
    "context-failure": lambda: setup_failure("offer", "force_tls_ctx_failure.c"),
    "round-trip": round_trip,
    "old-version": old_version,
    "not-reading": not_reading,
    "high-descriptor": high_descriptor,
    "late-flight": late_flight,
    "teardown-frees": teardown_frees,
    "pending-writers": pending_writers,
    "established-writers": established_writers,
    "handshake-write-blocked": handshake_write_blocked,
    "drip": drip,
    "reused-descriptor": reused_descriptor,
    "hook-reopens": hook_reopens,
    "script-writes": script_writes,
    "bot-not-reading": bot_not_reading,
}

try:
    for name in sys.argv[1:] or CASES:
        CASES[name]()
finally:
    WORK.cleanup()
