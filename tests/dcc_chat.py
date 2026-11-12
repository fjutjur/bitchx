#!/usr/bin/env python3
"""DCC CHAT against loopback peers: -SSL and -e are refused, plain chat
works, and an offer whose socket cannot be registered is dropped.

Usage: python3 tests/dcc_chat.py /absolute/path/to/BitchX [case ...]
Imports Client from network_regression.
"""
import os
from pathlib import Path
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import time

from compat import compiler, preload_libs, report
import network_regression
from network_regression import Client  # consumes binary path from argv

WORK = tempfile.TemporaryDirectory(prefix="bitchx-dcc-chat-")
WORKDIR = Path(WORK.name)


def preload(source):
    """LD_PRELOAD value for the interposer built from source, or None where
    interposing does not work (decided with a trivial interposer)."""
    libs = preload_libs(WORKDIR)
    if libs is None:
        return None
    lib = WORKDIR / (Path(source).stem + ".so")
    subprocess.run(compiler() + ["-shared", "-fPIC", str(Path(__file__).with_name(source)),
                                 "-o", str(lib)] + libs, check=True)
    # ASan's runtime must stay first; a client without it needs no ldd.
    linked = ""
    if shutil.which("ldd"):
        linked = subprocess.run(["ldd", network_regression.BINARY], check=True,
                                capture_output=True, text=True).stdout
    asan = next((line.split("=>", 1)[1].strip().split()[0] for line in linked.splitlines()
                 if "libasan.so" in line and "=>" in line), None)
    return ":".join(part for part in (asan, str(lib)) if part)


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, (needle, c.output[-2500:].decode(errors="replace"))
        time.sleep(0.02)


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


def no_connection(listener, seconds=1.0):
    listener.settimeout(seconds)
    try:
        conn, _ = listener.accept()
    except socket.timeout:
        return True
    conn.close()
    return False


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
    c.command("/on ^DCC_CONNECT * {echo $toupper(dcc-connected) $*}")
    c.barrier("dcc-chat-ready")
    return c


def chat_listener():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    return listener, listener.getsockname()[1]


def offer(c, kind, nick, port):
    c.send(f":{nick}!u@h PRIVMSG bxreview :\x01DCC {kind} chat 2130706433 {port}\x01\r\n".encode())


class Stream:
    """A peer socket and what it has received but not yet matched."""
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        sock.settimeout(5)

    def expect(self, marker):
        while marker not in self.buf:
            block = self.sock.recv(65536)
            assert block, (marker, self.buf)
            self.buf += block
        self.buf = self.buf[self.buf.index(marker) + len(marker):]


def no_active_chat(c, marker):
    start = len(c.output)
    c.command("/msg =peer must-not-be-sent")
    c.barrier(marker)
    after = bytes(c.output[start:])
    assert b"No DCC CHAT connection open to peer" in after or b"No active" in after, after


def ssl_refused():
    """DCC over TLS was removed: an offer typed SCHAT is unknown, and
    /dcc chat -ssl and /chat -ssl refuse instead of connecting in
    plaintext.  Plain /dcc chat still works both ways."""
    c = start_client()
    listener = conn = None
    try:
        listener, port = chat_listener()
        offer(c, "SCHAT", "peer", port)
        c.barrier("schat-offer")
        wait_output(c, b"Unknown DCC SCHAT")
        assert no_connection(listener), "connected for an SCHAT offer"

        offer(c, "CHAT", "peer", port)
        c.barrier("chat-offer")
        sent = len(c.received)
        for n, command in enumerate(("/dcc chat -ssl peer", "/chat -ssl peer", "/dcc chat -SSL other",
                                     "/dcc chat  -ssl peer", "/dcc bot -p 0 -ssl peer", "/chat peer -ssl",
                                     '/dcc chat peer "" -ssl', '/dcc bot peer "" -ssl', '/chat peer "" -ssl')):
            start = len(c.output)
            c.command(command)
            c.barrier(f"refused-{n}")
            assert b"-SSL is not supported" in c.output[start:], (command, c.output[start:])
        assert no_connection(listener), "connected for /dcc chat -ssl"
        assert not any(b"\x01DCC " in line for line in c.received[sent:]), c.received[sent:]
        assert b"DCC-CONNECTED" not in c.output

        c.command("/dcc chat peer")
        listener.settimeout(5)
        conn, _ = listener.accept()
        conn.settimeout(5)
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        conn.sendall(b"hello-from-peer\n")
        wait_output(c, b"hello-from-peer")
        c.command("/msg =peer hello-from-client")
        got = b""
        while b"hello-from-client\n" not in got:
            block = conn.recv(4096)
            assert block, got
            got += block
        print("PASS -SSL refused, SCHAT unknown, plain DCC CHAT works", flush=True)
    finally:
        for sock in (conn, listener):
            if sock:
                sock.close()
        finish(c)


def e_refused():
    """The -e password scramble was removed: every spelling the old option
    parser took as -e is refused, connects nothing and offers nothing.
    -e after the nick was never an option and still is not."""
    c = start_client()
    socks = []
    try:
        listener, port = chat_listener()
        socks.append(listener)
        offer(c, "CHAT", "peer", port)
        offer(c, "BOT", "peerbot", port)
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC SEND offered.bin 2130706433 {port} 10\x01\r\n".encode())
        c.barrier("offers")
        (c.path / "-e").write_bytes(b"file named -e\n")
        sent = len(c.received)
        for n, command in enumerate(("/dcc chat -e pass peer", "/chat -e pass peer", '/dcc chat "-e" pass peer',
                                     "/dcc chat -epass peer", "/dcc chat -encrypt pass peer",
                                     "/dcc chat -p 0 -e pass peer", "/dcc bot -e pass peerbot",
                                     "/dcc send -e pass other -e", "/dcc tsend -b 512 -e pass other -e",
                                     "/dcc resend -e pass other -e", "/dcc get -e pass peer",
                                     "/dcc tget -e pass peer offered.bin", "/dcc reget -e pass peer")):
            start = len(c.output)
            c.command(command)
            c.barrier(f"refused-{n}")
            assert b"-e is not supported" in c.output[start:], (command, c.output[start:])
        assert no_connection(listener), "connected for -e"
        assert not any(b"\x01DCC " in line for line in c.received[sent:]), c.received[sent:]
        assert b"DCC-CONNECTED" not in c.output

        # After the nick, -e is a file name or ignored, as before.
        start = len(c.output)
        c.command("/dcc send other -e")
        c.wait_wire(lambda l: l.startswith(b"PRIVMSG other :\x01DCC SEND -e "))
        c.command("/dcc close send other")      # else /quit asks first
        c.command("/dcc chat peer -e pass")
        listener.settimeout(5)
        conn, _ = listener.accept()
        socks.append(conn)
        conn.settimeout(5)
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        conn.sendall(b"hello-from-peer\n")
        wait_output(c, b"hello-from-peer")
        c.command("/msg =peer hello-from-client")
        Stream(conn).expect(b"hello-from-client\n")
        c.barrier("e-after-nick")
        assert b"-e is not supported" not in c.output[start:], c.output[start:]
        print("PASS -e refused where it was an option, nothing offered or connected; plain chat works", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def partyline():
    """Plaintext BOT link and partyline chats: a join reaches the bot and
    the other chats, .whom answers and asks the bot, /csay reaches both."""
    c = start_client()
    socks = []
    try:
        listener, port = chat_listener()
        socks.append(listener)
        listener.settimeout(5)
        offer(c, "BOT", "peerbot", port)
        c.barrier("bot-offer-seen")
        c.command("/dcc bot peerbot")
        conn, _ = listener.accept()
        socks.append(conn)
        bot = Stream(conn)
        wait_output(c, b"DCC-CONNECTED peerbot BOT")

        offer(c, "CHAT", "peer", port)
        c.barrier("chat-offer-seen")
        c.command("/dcc chat peer")
        conn, _ = listener.accept()
        socks.append(conn)
        chat = Stream(conn)
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        conn.sendall(b".chat\n")
        chat.expect(b"TwilightZone")
        bot.expect(b"join bxreview peer 0")

        c.command("/dcc chat peerc")
        line = c.wait_wire(lambda l: l.startswith(b"PRIVMSG peerc :\x01DCC CHAT "))
        conn = socket.create_connection(("127.0.0.1", int(line.rstrip(b"\x01").split()[-1])), timeout=5)
        socks.append(conn)
        party = Stream(conn)
        conn.sendall(b".chat\n")
        party.expect(b"TwilightZone")
        chat.expect(b"peerc")                   # chanout_but()
        conn.sendall(b".whom\n")
        party.expect(b"peerc")
        bot.expect(b"whom ")                    # dcc_printf()
        c.command("/csay csay-text")
        bot.expect(b"csay-text")
        chat.expect(b"csay-text")
        print("PASS plaintext bot link and partyline: join, .whom and /csay delivered", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def high_descriptor():
    """The connected socket's descriptor is too high for select(): the
    socket cannot be registered, so the offer is dropped.  An automatic
    GET has opened its file by then; that must be closed too."""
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
        listener, port = chat_listener()
        listener.settimeout(5)
        offer(c, "CHAT", "peer", port)
        c.barrier("offer-seen")
        flag.touch()
        c.command("/dcc chat peer")
        peer, _ = listener.accept()
        listener.close()
        flag.unlink()
        wait_output(c, b"File descriptor limit reached", 5)
        c.barrier("high-descriptor")
        assert closed_by_client(peer), "socket left open"
        no_active_chat(c, "high-descriptor-gone")
        peer.close()
        peer = None

        if not Path(f"/proc/{c.process.pid}/fd").exists():
            report("SKIP", "high descriptor, file offer: needs Linux /proc to see descriptors")
            return
        c.command(f"/set DCC_DLDIR {c.path}")
        c.command("/set DCC_AUTOGET ON")
        listener, port = chat_listener()
        listener.settimeout(5)
        c.barrier("autoget-on")
        flag.touch()
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC SEND high.bin 2130706433 {port} 10\x01\r\n".encode())
        c.barrier("file-offer")
        flag.unlink()
        peer, _ = listener.accept()
        listener.close()
        assert closed_by_client(peer), "socket left open"
        c.barrier("high-descriptor-file")
        assert (c.path / "high.bin").exists(), "the download file was not opened"
        left = []
        for fd in Path(f"/proc/{c.process.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith(str(c.path) + "/"):
                left.append((int(fd.name), target))
        assert not left, f"download file left open: {left}"
        print("PASS socket that cannot be registered: offer dropped, download file closed", flush=True)
    finally:
        if flag.exists():
            flag.unlink()
        if peer:
            peer.close()
        finish(c)


CASES = {
    "ssl-refused": ssl_refused,
    "e-refused": e_refused,
    "partyline": partyline,
    "high-descriptor": high_descriptor,
}

try:
    for name in sys.argv[1:] or CASES:
        CASES[name]()
finally:
    WORK.cleanup()
