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
        c.command("/msg =peer early-line")
        c.command("/csay early-csay")
        c.barrier("writes-tried")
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


def high_descriptor():
    """The connected socket's descriptor is too high for select(): the
    socket cannot be registered, so TLS must not be started on it."""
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
        print("PASS socket that cannot be registered: offer dropped", flush=True)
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
}

try:
    for name in sys.argv[1:] or CASES:
        CASES[name]()
finally:
    WORK.cleanup()
