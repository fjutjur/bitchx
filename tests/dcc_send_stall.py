#!/usr/bin/env python3
"""DCC SEND, TSEND and GET against loopback peers that read slowly, not
at all, or half-close: slow peers get every byte, and no peer stops the
client or makes it spin.

Usage: python3 tests/dcc_send_stall.py /absolute/path/to/BitchX [case ... | --list]
Imports Client from network_regression.
"""
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from compat import client_preload, compiler, cpu_seconds, preload_libs, report, require
import network_regression
from network_regression import Client  # consumes binary path from argv

WORK = tempfile.TemporaryDirectory(prefix="bitchx-dcc-send-")
WORKDIR = Path(WORK.name)
SIZE = 3 << 20


def preload(source):
    """LD_PRELOAD value for the interposer built from source, or None where
    interposing does not work."""
    libs = preload_libs(WORKDIR)
    if libs is None:
        return None
    lib = WORKDIR / (Path(source).stem + ".so")
    subprocess.run(compiler() + ["-shared", "-fPIC", str(Path(__file__).with_name(source)),
                                 "-o", str(lib)] + libs, check=True)
    return client_preload(network_regression.BINARY, lib)


def start_client(env=None, seconds=90):
    """A client killed after seconds: one blocked in a DCC write would
    otherwise never let the test reach its timeouts or cleanup."""
    saved = dict(os.environ)
    os.environ.update(env or {})
    try:
        c = Client()
    finally:
        os.environ.clear()
        os.environ.update(saved)
    c.watchdog = threading.Timer(seconds, c.process.kill)
    c.watchdog.daemon = True
    c.watchdog.start()
    c.command(f"/set DCC_DLDIR {c.path}")
    c.command("/on ^DCC_LOST * {echo $toupper(dcc-lost) $*}")
    c.barrier("dcc-send-ready")
    return c


def finish(c):
    c.watchdog.cancel()
    c.close()
    if c.process.returncode != 0:
        raise AssertionError((c.process.returncode, c.output[-2500:]))
    require(b"ERROR: AddressSanitizer" not in c.output)
    require(b"runtime error:" not in c.output)


def wait_for(c, needle, seconds=10):
    end = time.monotonic() + seconds
    while needle not in c.output:
        if c.process.poll() is not None:
            raise AssertionError(c.output[-2500:])
        if time.monotonic() >= end:
            raise AssertionError((needle, c.output[-1500:]))
        time.sleep(0.05)


def connection_state(c, port):
    """Both ends of the client's connection to port and the client's
    scheduler statistics, for a failure message: what Linux /proc has."""
    def read(name):
        try:
            return Path(name).read_text().splitlines()
        except OSError as exc:
            return [str(exc)]
    # local, remote, state, send:receive queue, timer, retransmits
    rows = [line.split()[1:7] for line in read("/proc/net/tcp") if f":{port:04X} " in line]
    return [" ".join(row) for row in rows], read(f"/proc/{c.process.pid}/schedstat")


def offered(c, command, fast):
    """/dcc <command> peer of a random file; return its data and a socket
    connected to the offer with a 4 KB receive buffer."""
    data = os.urandom(SIZE)
    (c.path / "out.bin").write_bytes(data)
    c.command(f"/set DCC_FAST {fast}")
    c.command(f"/dcc {command} peer out.bin")
    line = c.wait_wire(lambda l: l.startswith(b"PRIVMSG peer :\x01DCC SEND out.bin "))
    port = int(line.rstrip(b"\x01").split()[-2])
    conn = socket.socket()
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    conn.settimeout(10)
    conn.connect(("127.0.0.1", port))
    return data, conn


def responsive(c, marker):
    """A server PING is answered within 2 s, and the client then idles."""
    start = time.monotonic()
    c.barrier(marker)
    took = time.monotonic() - start
    if took >= 2:
        raise AssertionError(f"client took {took:.1f}s to answer")
    cpu = cpu_seconds(c.process.pid)
    time.sleep(1)
    require(cpu_seconds(c.process.pid) - cpu < 0.5, "client busy while the peer does not read")


def receive(conn, size, ack, pause=0.0005):
    """Read 4 KB at a time, pausing after each read; acknowledge each
    read with the byte count when ack is set, as GET does."""
    got = bytearray()
    end = time.monotonic() + 60
    while len(got) < size:
        if time.monotonic() >= end:
            raise AssertionError(f"{len(got)} of {size} bytes")
        block = conn.recv(4096)
        if not block:
            raise AssertionError(f"closed after {len(got)} of {size} bytes")
        got += block
        if ack:
            conn.sendall(struct.pack(">I", len(got) & 0xffffffff))
        time.sleep(pause)
    return bytes(got)


def slow_reader():
    """A slow receiver gets the whole file, byte for byte: SEND with
    acknowledgements, TSEND without any (as TDCC receivers do), each
    with DCC_FAST ON and OFF."""
    for command in ("send", "tsend"):
        for fast in ("ON", "OFF"):
            c = start_client()
            conn = None
            try:
                data, conn = offered(c, command, fast)
                require(receive(conn, SIZE, command == "send") == data, "file differs")
                conn.close()
                conn = None
                wait_for(c, f"DCC-LOST peer {command.upper()} out.bin".encode())
                if b"TRANSFER COMPLETE" not in c.output:
                    raise AssertionError(c.output[-1500:])
                print(f"PASS /dcc {command}, DCC_FAST {fast}: slow reader got {SIZE} bytes intact", flush=True)
            finally:
                if conn:
                    conn.close()
                finish(c)


def partial_writes():
    """TSEND with 16 KB blocks into a small client send buffer
    (small_sndbuf.c): blocks only partly fit, and the rest must follow
    when the socket is writable.  The receiver sends no acks."""
    library = small_sndbuf()
    if library is None:
        return
    c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
    conn = None
    try:
        c.command("/set DCC_BLOCK_SIZE 16384")
        data, conn = offered(c, "tsend", "ON")
        require(receive(conn, SIZE, False) == data, "file differs")
        conn.close()
        conn = None
        wait_for(c, b"DCC-LOST peer TSEND out.bin")
        if b"TRANSFER COMPLETE" not in c.output:
            raise AssertionError(c.output[-1500:])
        print("PASS /dcc tsend, 16 KB blocks, small send buffer: file intact", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def idle_progress():
    """A TSEND that progresses only by partial writes (16 KB blocks, small
    send buffer, a reader slower than the idle limit of 3 s) is not
    closed as idle."""
    library = small_sndbuf()
    if library is None:
        return
    c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
    conn = None
    try:
        c.command("/set DCC_BLOCK_SIZE 16384")
        c.command("/set _CDCC_CLOSE_IDLE_SENDS_TIME 1")    # idle after 3 s
        data, conn = offered(c, "tsend", "ON")
        start = time.monotonic()
        require(receive(conn, SIZE, False, pause=0.01) == data, "file differs")
        took = time.monotonic() - start
        if took <= 5:
            raise AssertionError(f"too fast to test the idle limit: {took:.1f}s")
        conn.close()
        conn = None
        wait_for(c, b"DCC-LOST peer TSEND out.bin")
        if b"TRANSFER COMPLETE" not in c.output:
            raise AssertionError(c.output[-1500:])
        print(f"PASS /dcc tsend by partial writes for {took:.0f}s: not closed as idle", flush=True)
    finally:
        if conn:
            conn.close()
        finish(c)


def not_reading():
    """A receiver that never reads (SEND: but acknowledges): the client
    keeps answering the server and does not spin.  The transfer waits."""
    for command, fast in (("send", "OFF"), ("send", "ON"), ("tsend", "ON"), ("tsend", "OFF")):
        c = start_client()
        conn = None
        try:
            data, conn = offered(c, command, fast)
            if command == "send":
                conn.setblocking(False)
                for k in range(1, 3000):
                    try:
                        conn.send(struct.pack(">I", k * 2048))
                    except BlockingIOError:
                        break
                    time.sleep(0.001)
            else:
                time.sleep(1)
            responsive(c, f"stuck-{command}-{fast}")
            c.command("/dcc close send peer")      # else /quit asks first
            c.barrier(f"closed-{command}-{fast}")
            print(f"PASS /dcc {command}, DCC_FAST {fast}: peer not reading, client answers", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


def half_close():
    """A receiver that shuts down its sending side and stops reading.
    SEND can get no more acknowledgements and is closed; TSEND keeps the
    transfer.  Either way the client answers and does not spin."""
    for command, fast in (("send", "OFF"), ("send", "ON"), ("tsend", "ON")):
        c = start_client()
        conn = None
        try:
            data, conn = offered(c, command, fast)
            conn.shutdown(socket.SHUT_WR)
            time.sleep(1)
            responsive(c, f"half-{command}-{fast}")
            if command == "send":
                if b"closed dcc send" not in c.output:
                    raise AssertionError(c.output[-1500:])
            else:
                c.command("/dcc close send peer")
            c.barrier(f"half-closed-{command}-{fast}")
            print(f"PASS /dcc {command}, DCC_FAST {fast}: peer half-closed, no spin", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


def half_ack():
    """Acknowledgements that arrive in pieces: the first is split and its
    second half held back while the client must stay responsive, the
    rest are split 1 + 3 bytes.  With DCC_FAST OFF every ack must be
    whole and exact, and the file still arrives intact."""
    for fast in ("OFF", "ON"):
        c = start_client()
        conn = None
        try:
            data, conn = offered(c, "send", fast)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)    # pieces go out at once
            got = bytearray()
            end = time.monotonic() + 60
            while len(got) < SIZE:
                if time.monotonic() >= end:
                    raise AssertionError(f"{len(got)} of {SIZE} bytes")
                block = conn.recv(4096)
                if not block:
                    raise AssertionError(f"closed after {len(got)} of {SIZE} bytes")
                got += block
                ack = struct.pack(">I", len(got))
                if len(got) == len(block):
                    conn.sendall(ack[:2])
                    time.sleep(0.5)
                    responsive(c, f"half-ack-{fast}")
                    conn.sendall(ack[2:])
                else:
                    conn.sendall(ack[:1])
                    time.sleep(0.0005)
                    conn.sendall(ack[1:])
            require(bytes(got) == data, "file differs")
            wait_for(c, b"DCC-LOST peer SEND out.bin")
            if b"TRANSFER COMPLETE" not in c.output:
                raise AssertionError(c.output[-1500:])
            print(f"PASS /dcc send, DCC_FAST {fast}: acks in pieces, file intact", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


def get_offer(c, fast, kind="SEND", size=SIZE):
    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    lst.bind(("127.0.0.1", 0))
    lst.listen(1)
    lst.settimeout(5)
    c.command(f"/set DCC_FAST {fast}")
    c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC {kind} in.bin 2130706433 "
           f"{lst.getsockname()[1]} {size}\x01\r\n".encode())
    c.barrier(f"get-offer-{fast}")
    c.command("/dcc tget peer" if kind == "TSEND" else "/dcc get peer")
    conn, _ = lst.accept()
    lst.close()
    return conn


def small_sndbuf():
    library = preload("small_sndbuf.c")
    if library is None:
        report("SKIP", "GET cases: LD_PRELOAD does not work here")
    return library


def get_slow_acks():
    """GET from a sender that sends the whole file, shuts down its sending
    side, and only then reads the client's acks, slowly.  The client's
    send buffer is small (small_sndbuf.c), so its acks back up and the
    last one is still waiting when the file is complete and the sender's
    EOF arrives.  The file arrives intact, the acks are whole 4-byte
    counts that only grow, and the last one is the file size.

    With the acks left unread, larger transfers could stall in TCP long
    enough to time out under load.  256 KB in small paced writes still
    backs the acks up."""
    library = small_sndbuf()
    if library is None:
        return
    size = 256 << 10
    for fast in ("OFF", "ON"):
        c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
        conn = None
        try:
            conn = get_offer(c, fast, size=size)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(10)
            data = os.urandom(size)
            acks = bytearray()
            for i in range(0, size, 16):        # paced: many small reads, many acks
                conn.sendall(data[i:i + 16])
                time.sleep(0.0001)
            conn.shutdown(socket.SHUT_WR)
            before = connection_state(c, conn.getsockname()[1])
            try:
                wait_for(c, b"TRANSFER COMPLETE")
            except AssertionError:
                print("connection when all was sent:", before, flush=True)
                print("connection now:", connection_state(c, conn.getsockname()[1]), flush=True)
                raise
            responsive(c, f"get-eof-{fast}")       # the EOF is not polled while the last ack waits
            while len(acks) < 4 or len(acks) % 4 or struct.unpack(">I", acks[-4:])[0] != size:
                block = conn.recv(64)
                if not block:
                    raise AssertionError(f"closed before the last ack: {len(acks)} bytes of acks")
                acks += block
                time.sleep(0.001)
            if len(acks) % 4 != 0:
                raise AssertionError(f"{len(acks)} bytes of acks")
            values = [v for (v,) in struct.iter_unpack(">I", acks)]
            require(all(a < b for a, b in zip(values, values[1:])), "acks out of order")
            require(values[-1] == size)
            require((c.path / "in.bin").read_bytes() == data, "file differs")
            if c.output.count(b"TRANSFER COMPLETE") != 1:
                raise AssertionError(c.output[-1500:])
            print(f"PASS GET, DCC_FAST {fast}: late ack reader, file intact, "
                  f"{len(values)} acks in order, last {values[-1]}", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


def get_linger():
    """A sender that never reads acks: once the file is complete the GET is
    reported complete and the file closed at once; the socket waits for
    the last ack at most a few seconds.  A TGET does not wait at all."""
    library = small_sndbuf()
    if library is None:
        return
    if not Path("/proc/net/tcp").exists():
        report("SKIP", "get linger: needs Linux /proc to see descriptors")
        return
    for kind in ("SEND", "TSEND"):
        c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
        conn = None
        try:
            size = 256 << 10
            conn = get_offer(c, "ON", kind, size)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            data = os.urandom(size)
            for i in range(0, size, 16):        # many reads, acks back up
                conn.sendall(data[i:i + 16])
                time.sleep(0.0001)
            wait_for(c, b"TRANSFER COMPLETE")
            done = time.monotonic()
            # The line is printed just before the file is closed.  An answer
            # shows that the client is past both; the wait for the last ack
            # does not hold it up.
            c.barrier(f"linger-complete-{kind}")
            require((c.path / "in.bin").read_bytes() == data, "file differs")
            fds = Path(f"/proc/{c.process.pid}/fd")
            if fds.exists():
                files = []
                for f in fds.iterdir():
                    try:
                        files.append(os.readlink(f))
                    except OSError:
                        pass
                require(not any(t.endswith("/in.bin") for t in files), "download file left open")
            # The sender still reads nothing: the last ack cannot leave.
            limit = 1 if kind == "TSEND" else 8
            port = conn.getsockname()[1]
            while client_has_socket(c.process.pid, port):
                time.sleep(0.5)
                c.barrier(f"linger-{kind}-{time.monotonic():.1f}")   # the deadline is checked on activity
                if time.monotonic() - done >= limit:
                    raise AssertionError(f"socket open {limit}s after completion")
            took = time.monotonic() - done      # also when the first answer came late
            if took >= limit:
                raise AssertionError(f"socket closed only {took:.1f}s after completion")
            print(f"PASS {'TGET' if kind == 'TSEND' else 'GET'}, sender not reading acks: complete, "
                  f"file closed, socket closed after {took:.1f}s", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


def get_reoffer():
    """A GET that is complete but still waiting for its last ack does not
    block a new offer of the same file from the same nick: one during
    the wait (and it can be fetched), and one that arrives after the
    wait's deadline but before the client has ended the wait."""
    library = small_sndbuf()
    if library is None:
        return
    if not Path("/proc/net/tcp").exists():
        report("SKIP", "get reoffer: needs Linux /proc to see descriptors")
        return
    c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
    socks = []
    try:
        c.command("/on ^DCC_REQUEST * {echo $toupper(dcc-request) $*}")
        # command() only writes the line. Without this barrier the first
        # offer is parsed before /ON, so that request is not echoed and
        # the count below is 2.
        c.barrier("request-hook")
        size = 256 << 10
        first = get_offer(c, "ON", "SEND", size)
        socks.append(first)
        first.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        data = os.urandom(size)
        for i in range(0, size, 16):            # acks back up; the first never reads them
            first.sendall(data[i:i + 16])
            time.sleep(0.0001)
        wait_for(c, b"TRANSFER COMPLETE")
        done = time.monotonic()
        require(client_has_socket(c.process.pid, first.getsockname()[1]), "not waiting for the last ack")

        second = get_offer(c, "ON", "SEND", 4096)       # offered and fetched during the wait
        socks.append(second)
        again = os.urandom(4096)
        second.sendall(again)
        wait_for(c, b"TRANSFER COMPLETE", 10)
        end = time.monotonic() + 10
        while c.output.count(b"TRANSFER COMPLETE") < 2:
            if time.monotonic() >= end:
                raise AssertionError(c.output[-1500:])
            time.sleep(0.05)
        c.barrier("second-complete")    # the line comes just before the file is closed
        require((c.path / "in.bin").read_bytes() == again, "second file differs")
        require(client_has_socket(c.process.pid, first.getsockname()[1]), "the wait ended too soon to test")

        time.sleep(max(0.0, done + 6 - time.monotonic()))   # past the deadline, no activity
        third = socket.socket()
        socks.append(third)
        third.bind(("127.0.0.1", 0))
        third.listen(1)
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC SEND in.bin 2130706433 "
               f"{third.getsockname()[1]} 4096\x01\r\n".encode())
        c.barrier("third-offer")
        if c.output.count(b"DCC-REQUEST peer") != 3:
            raise AssertionError(c.output[-1500:])
        if b"while previous session active" in c.output:
            raise AssertionError(c.output[-1500:])
        require(not client_has_socket(c.process.pid, first.getsockname()[1]), "the wait did not end")
        c.command("/dcc close get peer")
        c.barrier("third-closed")
        print("PASS GET waiting for its last ack: same file offered again during and after the wait, accepted", flush=True)
    finally:
        for sock in socks:
            sock.close()
        finish(c)


def client_has_socket(pid, port):
    """Whether the client holds a descriptor for its connection to
    127.0.0.1:port (Linux /proc)."""
    inodes = set()
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if int(fields[2].split(":")[1], 16) == port:
            inodes.add(f"socket:[{fields[9]}]")
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            if os.readlink(fd) in inodes:
                return True
        except OSError:
            pass
    return False


def get_not_reading():
    """GET from a sender that never reads the client's acks: the client
    keeps answering, with DCC_FAST OFF (blocking socket) and ON."""
    library = small_sndbuf()
    if library is None:
        return
    for fast in ("OFF", "ON"):
        c = start_client({"LD_PRELOAD": library, "BX_TEST_SNDBUF": "4096"})
        conn = None
        try:
            conn = get_offer(c, fast)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(2)
            # one byte at a time: about one 4-byte ack per byte.  A client
            # blocked on its acks stops reading, and this send times out.
            sent = 0
            end = time.monotonic() + 15
            try:
                while sent < 20000 and time.monotonic() < end:
                    sent += conn.send(b"g")
                    time.sleep(0.0002)
            except socket.timeout:
                pass
            responsive(c, f"get-stuck-{fast}")
            c.command("/dcc close get peer")
            c.barrier(f"get-closed-{fast}")
            print(f"PASS GET, DCC_FAST {fast}: sender not reading acks ({sent} bytes), client answers", flush=True)
        finally:
            if conn:
                conn.close()
            finish(c)


CASES = {
    "slow-reader": slow_reader,
    "partial-writes": partial_writes,
    "idle-progress": idle_progress,
    "not-reading": not_reading,
    "half-close": half_close,
    "half-ack": half_ack,
    "get-slow-acks": get_slow_acks,
    "get-linger": get_linger,
    "get-reoffer": get_reoffer,
    "get-not-reading": get_not_reading,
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
