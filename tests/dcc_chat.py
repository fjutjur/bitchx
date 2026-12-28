#!/usr/bin/env python3
"""DCC CHAT against loopback peers: -SSL and -e are refused, plain chat
works, an offer whose socket cannot be registered is dropped, and a CHAT
or BOT peer that stops reading is closed without stopping the client.

Usage: python3 tests/dcc_chat.py /absolute/path/to/BitchX [case ... | --list]
Imports Client from network_regression.
"""
from functools import partial
import os
from pathlib import Path
import re
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import client_preload, compiler, cpu_seconds, long_bits, own_port, preload_libs, report, require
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
    return client_preload(network_regression.BINARY, lib)


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        if c.process.poll() is not None:
            raise AssertionError(c.output[-2500:])
        if time.monotonic() >= end:
            raise AssertionError((needle, c.output[-2500:].decode(errors="replace")))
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
    if hasattr(c, "watchdog"):
        c.watchdog.cancel()
    c.close()
    if c.process.returncode != 0:
        raise AssertionError((c.process.returncode, c.output[-2500:]))
    require(b"ERROR: AddressSanitizer" not in c.output)
    require(b"runtime error:" not in c.output)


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


def watched_client(seconds=60):
    """start_client(), killed after seconds.  A client blocked in a DCC
    write stops reading stdin, and a test writing to it blocks too; once
    the client is killed every write and wait fails instead."""
    c = start_client()
    c.watchdog = threading.Timer(seconds, c.process.kill)
    c.watchdog.daemon = True
    c.watchdog.start()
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
            require(block, (marker, self.buf))
            self.buf += block
        self.buf = self.buf[self.buf.index(marker) + len(marker):]


def no_active_chat(c, marker):
    start = len(c.output)
    c.command("/msg =peer must-not-be-sent")
    c.barrier(marker)
    after = bytes(c.output[start:])
    require(b"No DCC CHAT connection open to peer" in after or b"No active" in after, after)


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
        require(no_connection(listener), "connected for an SCHAT offer")

        offer(c, "CHAT", "peer", port)
        c.barrier("chat-offer")
        sent = len(c.received)
        for n, command in enumerate(("/dcc chat -ssl peer", "/chat -ssl peer", "/dcc chat -SSL other",
                                     "/dcc chat  -ssl peer", "/dcc bot -p 0 -ssl peer", "/chat peer -ssl",
                                     '/dcc chat peer "" -ssl', '/dcc bot peer "" -ssl', '/chat peer "" -ssl')):
            start = len(c.output)
            c.command(command)
            c.barrier(f"refused-{n}")
            if b"-SSL is not supported" not in c.output[start:]:
                raise AssertionError((command, c.output[start:]))
        require(no_connection(listener), "connected for /dcc chat -ssl")
        if any(b"\x01DCC " in line for line in c.received[sent:]):
            raise AssertionError(c.received[sent:])
        require(b"DCC-CONNECTED" not in c.output)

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
            require(block, got)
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
            if b"-e is not supported" not in c.output[start:]:
                raise AssertionError((command, c.output[start:]))
        require(no_connection(listener), "connected for -e")
        if any(b"\x01DCC " in line for line in c.received[sent:]):
            raise AssertionError(c.received[sent:])
        require(b"DCC-CONNECTED" not in c.output)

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
        if b"-e is not supported" in c.output[start:]:
            raise AssertionError(c.output[start:])
        print("PASS -e refused where it was an option, nothing offered or connected; plain chat works", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def partyline():
    """Plaintext BOT link and partyline chats: a join reaches the bot and
    the other chats, .whom answers and asks the bot, /csay reaches both."""
    c = start_client()
    c.command("/set BOT_PASSWD sesame")
    c.command("/set BOT_MODE ON")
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
        conn.sendall(b".chat sesame\n")
        chat.expect(b"TwilightZone")
        bot.expect(b"join bxreview peer 0")

        c.command("/dcc chat peerc")
        line = c.wait_wire(lambda l: l.startswith(b"PRIVMSG peerc :\x01DCC CHAT "))
        conn = socket.create_connection(("127.0.0.1", int(line.rstrip(b"\x01").split()[-1])), timeout=5)
        socks.append(conn)
        party = Stream(conn)
        conn.sendall(b".chat sesame\n")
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
        require(closed_by_client(peer), "socket left open")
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
        require(closed_by_client(peer), "socket left open")
        c.barrier("high-descriptor-file")
        require((c.path / "high.bin").exists(), "the download file was not opened")
        left = []
        for fd in Path(f"/proc/{c.process.pid}/fd").iterdir():
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith(str(c.path) + "/"):
                left.append((int(fd.name), target))
        if left:
            raise AssertionError(f"download file left open: {left}")
        print("PASS socket that cannot be registered: offer dropped, download file closed", flush=True)
    finally:
        if flag.exists():
            flag.unlink()
        if peer:
            peer.close()
        finish(c)


def stuck_peer(c, kind, nick, direction, rcvbuf=4096):
    """A DCC CHAT or BOT whose peer has a small receive buffer and never
    reads.  "accepted": the client offers and the peer connects;
    "connected": the peer offers and the client connects, as it does
    with DCC_FAST OFF for "blocking"."""
    if direction == "accepted":
        c.command(f"/dcc {kind.lower()} {nick}")
        line = c.wait_wire(lambda l: l.startswith(f"PRIVMSG {nick} :\x01DCC {kind} ".encode()))
        conn = socket.socket()
        if rcvbuf:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        conn.settimeout(5)
        conn.connect(("127.0.0.1", int(line.rstrip(b"\x01").split()[-1])))
    else:
        if direction == "blocking":
            c.command("/set DCC_FAST OFF")
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        offer(c, kind, nick, listener.getsockname()[1])
        c.barrier(f"{nick}-offer-seen")
        c.command(f"/dcc {kind.lower()} {nick}")
        conn, _ = listener.accept()
        listener.close()
        conn.settimeout(5)
    wait_output(c, f"DCC-CONNECTED {nick} {kind}".encode())
    return conn


def flood(c, command, lost, batches=120):
    """Send batches of 100 long lines until the DCC_LOST hook reports
    lost.  A client blocked in a write fails the barrier, or the
    watchdog ends a write to its stdin (watched_client())."""
    for batch in range(batches):
        for i in range(100):
            c.command(f"{command} {batch:03d}{i:03d}{'x' * 400}")
        c.barrier(f"flood-{batch}")
        if lost in c.output:
            return batch + 1
    raise AssertionError(f"{batches * 40} KB written to a peer that does not read")


def not_reading(kind, direction):
    """A peer that stops reading: once its socket takes no more, the chat
    or bot link is closed.  The client never waits on it: it keeps
    answering the server and does not spin afterwards."""
    command, nick = {"CHAT": ("/msg =peer", "peer"), "BOT": ("/csay", "peerbot")}[kind]
    c = watched_client()
    conn = None
    try:
        c.command("/on ^DCC_LOST * {echo $toupper(dcc-lost) $*}")
        conn = stuck_peer(c, kind, nick, direction)
        batches = flood(c, command, f"DCC-LOST {nick} {kind}".encode())
        cpu = cpu_seconds(c.process.pid)
        time.sleep(1)
        require(cpu_seconds(c.process.pid) - cpu < 0.5, "client busy after closing the link")
        start = time.monotonic()
        c.barrier(f"{kind}-{direction}-responsive")
        require(time.monotonic() - start < 2, "client slow to answer")
        if kind == "CHAT":
            no_active_chat(c, f"{direction}-gone")
        require(closed_by_client(conn), "socket left open")
        print(f"PASS {kind} {direction}, peer not reading: closed after {batches} batches", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def fanout_not_reading():
    """Partyline fan-out: a linked bot sends chan lines, which go to every
    partyline chat.  A member that stops reading is closed; the bot link
    and the other member, which reads every batch before the next is
    sent, are still served."""
    c = watched_client()
    c.command("/set BOT_PASSWD sesame")
    c.command("/set BOT_MODE ON")
    socks = []
    try:
        c.command("/on ^DCC_LOST * {echo $toupper(dcc-lost) $*}")
        bot = stuck_peer(c, "BOT", "peerbot", "connected")
        socks.append(bot)
        stuck = stuck_peer(c, "CHAT", "stuck", "accepted")
        socks.append(stuck)
        stuck.sendall(b".chat sesame\n")
        member = Stream(stuck_peer(c, "CHAT", "member", "accepted", rcvbuf=None))
        socks.append(member.sock)
        member.sock.sendall(b".chat sesame\n")
        member.expect(b"TwilightZone")
        for batch in range(250):
            bot.sendall(b"".join(b"chan otherbot 0 who@otherbot %03d%03d%s\n" % (batch, i, b"y" * 400)
                                 for i in range(50)))
            member.expect(b"%03d049" % batch)
            c.barrier(f"fanout-{batch}")
            if b"DCC-LOST stuck CHAT" in c.output:
                break
        else:
            raise AssertionError("5 MB fanned out to a member that does not read")
        if b"DCC-LOST member" in c.output or b"DCC-LOST peerbot" in c.output:
            raise AssertionError(c.output[-2000:])
        require(closed_by_client(stuck), "stuck member left open")
        c.command("/csay after-fanout")
        member.expect(b"after-fanout")
        print(f"PASS partyline member not reading: closed after {batch + 1} batches, link and member kept", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def pending_offer_kept():
    """.whom from a partyline chat is sent to every BOT socket, including
    the listener of a pending /dcc bot offer.  That write fails, but must
    not end the offer: it can still be accepted afterwards."""
    c = watched_client()
    c.command("/set BOT_PASSWD sesame")
    c.command("/set BOT_MODE ON")
    socks = []
    try:
        c.command("/dcc bot peerbot")
        line = c.wait_wire(lambda l: l.startswith(b"PRIVMSG peerbot :\x01DCC BOT "))
        port = int(line.rstrip(b"\x01").split()[-1])
        member = Stream(stuck_peer(c, "CHAT", "member", "accepted"))
        socks.append(member.sock)
        member.sock.sendall(b".chat sesame\n")
        member.expect(b"TwilightZone")
        member.sock.sendall(b".whom\n")
        member.expect(b"member")
        c.barrier("whom-sent")
        socks.append(socket.create_connection(("127.0.0.1", port), timeout=5))
        wait_output(c, b"DCC-CONNECTED peerbot BOT")
        print("PASS pending /dcc bot offer survives .whom and is accepted", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def struct_fields():
    """Structure fields narrower than int are read at their own size:
    REMPORT and LOCALPORT of $DCC(fd)-> (unsigned short) and CHOP, HOP,
    VOICE, BOUND and CONNECTED of $CHANNEL()-> (char).  They were read as
    int, taking in the members after them.  $NICK()-> names BANCOUNT and
    BANTIME (they were a second KICKCOUNT and KICKTIME).  time_t and
    unsigned long fields are read and written at their full width; as int
    they kept the low 32 bits.  unsigned long fields are parsed and
    printed unsigned.  $CHANNEL()->NICK and ->NICK->nick read a copy of
    the nick list; a rename onto a listed nick and a ban the server
    lists twice leave one entry each."""
    port = own_port(high=True)
    c = start_client()
    conn = None
    try:
        c.command(f"/dcc chat -p {port} peer")
        c.wait_wire(lambda l: l.startswith(b"PRIVMSG peer :\x01DCC CHAT "))
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        wait_output(c, b"DCC-CONNECTED peer CHAT")
        c.command("/eval echo DCCITEM $dccitem(1)")
        c.barrier("struct-item")
        fd = re.search(rb"DCCITEM .* #(\d+) ", bytes(c.output)).group(1).decode()
        c.command(f"/eval echo PORTS $DCC({fd})->LOCALPORT $DCC({fd})->REMPORT [$DCC({fd})->]")
        c.barrier("struct-ports")
        local, rem, whole = re.search(rb"PORTS (-?\d+) (-?\d+) \[([^]]*)\]", bytes(c.output)).groups()
        require(int(local) == port, (local, port))
        require(0 <= int(rem) < 65536, rem)
        require(whole.split(b",")[13:15] == [rem, local], whole)

        # voiced, nothing else: only VOICE is set among the flags
        c.send(b":bxreview!u@h JOIN :#fields\r\n"
               b":test.local 353 bxreview = #fields :bxreview other\r\n"
               b":test.local 366 bxreview #fields :End of /NAMES list.\r\n"
               b":test.local 352 bxreview #fields u h test.local other H :0 Real\r\n"
               b":test.local 315 bxreview #fields :End of /WHO list.\r\n"
               b":test.local 367 bxreview #fields wide setter 5000000000\r\n"
               b":test.local 367 bxreview #fields twice first 1000\r\n"
               b":test.local 367 bxreview #fields twice second 2000\r\n"
               b":other!u@h MODE #fields +v bxreview\r\n")
        c.barrier("fields-joined")
        names = ("CHOP", "HOP", "VOICE", "BOUND", "CONNECTED")
        c.command("/eval echo FIELDS " + " ".join(f"$CHANNEL(#fields)->{f}" for f in names))
        c.barrier("fields")
        values = re.search(rb"FIELDS (-?\d+) (-?\d+) (-?\d+) (-?\d+) (-?\d+)", bytes(c.output)).groups()
        flags = dict(zip(names, (int(v) for v in values)))
        require(flags["VOICE"] == 1 and flags["CHOP"] == 0 and flags["HOP"] == 0, flags)
        require(all(v in (0, 1) for v in flags.values()), flags)

        # $NICK()-> had KICKCOUNT and KICKTIME twice; the second pair is the ban pair
        c.command("/eval echo BANS $NICK(other)->BANCOUNT[7] $NICK(other)->BANTIME[12345] "
                  "$NICK(other)->KICKCOUNT $NICK(other)->KICKTIME")
        c.barrier("nick-bans")
        bans = re.search(rb"BANS ([^\n]*)", bytes(c.output)).group(1).split()
        require(bans[:3] == [b"7", b"12345", b"0"] and bans[3] != b"12345", bans)

        # past 32 bits: time_t written and read back, a ban time from the
        # server, and the window lastlog level DEBUG (bit 31).  Time fields
        # are parsed and printed as long, unsigned long fields as unsigned
        # long; where long is 32 bits the values saturate at their bounds.
        bits = long_bits(network_regression.BINARY)
        long_max, long_min, ulong_max = 2 ** (bits - 1) - 1, -2 ** (bits - 1), 2 ** bits - 1

        def as_long(n):
            return str(min(max(n, long_min), long_max)).encode()

        def as_ulong(n):
            return str(min(n, ulong_max)).encode()

        c.command("/window lastlog_level debug")
        wide = {
            "IDLE": "$NICK(other)->IDLE_TIME[5000000000]",
            "SENTDEOP": "$NICK(other)->SENT_DEOP_TIME[5000000000]",
            "MAXIDLE": "$CHANNEL(#fields)->MAXIDLE[5000000000]",
            "AWAY": "$SERVER(0)->AWAYTIME[5000000000]",
            "LEVEL": "$WINDOW()->LASTLOG_LEVEL",
            "MINTIME": "$SERVER(0)->AWAYTIME[-9223372036854775808]",
            "ULONG32": "$WINDOW()->NOTIFY_LEVEL[6442450944]",
            "ULONGMAX": "$WINDOW()->NOTIFY_LEVEL[18446744073709551615]",
            "BAN": "$CHANNEL(#fields)->BANS->wide",
        }
        for tag, expr in wide.items():
            c.command(f"/eval echo WIDE-{tag} {expr}")
        c.barrier("wide")
        got = {tag: re.search(rb"WIDE-" + tag.encode() + rb" ([^\n]*)", bytes(c.output)).group(1).strip()
               for tag in wide}
        want = {"IDLE": as_long(5000000000), "SENTDEOP": as_long(5000000000),
                "MAXIDLE": as_long(5000000000), "AWAY": as_long(5000000000), "LEVEL": b"2147483648",
                "MINTIME": as_long(-9223372036854775808), "ULONG32": as_ulong(6442450944),
                "ULONGMAX": as_ulong(18446744073709551615)}
        require(all(got[t] == want[t] for t in want), (bits, got))
        if got["BAN"].split(b",")[4] != as_long(5000000000):
            raise AssertionError((bits, got["BAN"]))

        # ->NICK walks a sorted copy of the nick list and frees it after.
        # A rename onto a nick already there, and the ban listed twice
        # above, leave one entry each: the renamed user and the first ban.
        c.send(b":third!u@h JOIN :#fields\r\n"
               b":fourth!f@fourth.host JOIN :#fields\r\n"
               b":fourth!f@fourth.host NICK :third\r\n")
        c.barrier("nicks-joined")
        lists = {"NICKS": "$CHANNEL(#fields)->NICK", "OTHER": "$CHANNEL(#fields)->NICK->other",
                 "THIRD": "$CHANNEL(#fields)->NICK->third", "BANS": "$CHANNEL(#fields)->BANS",
                 "TWICE": "$CHANNEL(#fields)->BANS->twice"}
        for tag, expr in lists.items():
            c.command(f"/eval echo LIST-{tag} {expr}")
        c.barrier("lists")
        got = {tag: re.search(rb"LIST-" + tag.encode() + rb" ([^\n]*)", bytes(c.output)).group(1).strip()
               for tag in lists}
        require(sorted(got["NICKS"].split(b",")) == [b"other", b"third"], got)
        require(got["OTHER"].split(b",")[:2] == [b"other", b"u@h"], got)
        third = got["THIRD"].split(b",")
        require(third[:2] == [b"third", b"f@fourth.host"], got)
        require(got["BANS"] == b"twice,wide", got)
        require(got["TWICE"].split(b",")[:5] == [b"twice", b"first", b"0", b"0", b"1000"], got)
        print(f"PASS $DCC(fd)-> ports LOCALPORT {int(local)} REMPORT {int(rem)}; $CHANNEL()-> {flags}; "
              f"$NICK()-> BANCOUNT, BANTIME; time and level fields with {bits}-bit long", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


CASES = {
    "ssl-refused": ssl_refused,
    "e-refused": e_refused,
    "partyline": partyline,
    "high-descriptor": high_descriptor,
    **{f"not-reading-{kind}-{direction}".lower(): partial(not_reading, kind, direction)
       for kind in ("CHAT", "BOT") for direction in ("accepted", "connected", "blocking")},
    "fanout-not-reading": fanout_not_reading,
    "pending-offer-kept": pending_offer_kept,
    "struct-fields": struct_fields,
}

if sys.argv[1:] == ["--list"]:
    print("\n".join(CASES))
    WORK.cleanup()
    sys.exit()

try:
    for name in sys.argv[1:] or CASES:
        CASES[name]()
finally:
    WORK.cleanup()
