#!/usr/bin/env python3
"""CONNECT_DELAY separates reconnects and does not hold up the first connect.

Usage: python3 tests/first_connect_delay.py /absolute/path/to/BitchX
With CONNECT_DELAY at DELAY seconds, the client must connect at once to a
server named on the command line, and to one named with /SERVER in a client
started without a connection.  After the server drops it, after a first
attempt that is refused, and for a /SERVER switch to another server, the next
attempt must wait for the delay.

The client prints the times itself, from its hooks, so it does not matter
when this process gets to read them.
"""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import client_preload, compiler, preload_libs, report, utf8_locale

BINARY = str(Path(sys.argv[1]).resolve())
DELAY = 6
# Well below DELAY, with room for a slow machine.
AT_ONCE = 4
# What stopped_clock.c always answers.
STOPPED = 1700000000
# The hooks run before the client notes the time a wait starts from, and
# before it connects.
STAMPS = """\
on #-window 1 "*Connecting to port*" echo stamp-attempt-$5 $utime()
on #-window 1 "*Connection closed from*" echo stamp-lost $utime()
on #-window 1 "*Unable to connect to port*" echo stamp-refused $utime()
eval echo stamp-loaded $utime()
"""


class Client:
    def __init__(self, *args, preload=None):
        self.temp = tempfile.TemporaryDirectory(prefix="bitchx-delay-")
        home = Path(self.temp.name)
        (home / ".BitchX").mkdir(mode=0o700)
        (home / ".bitchxrc").write_text(
            f"set CONNECT_DELAY {DELAY}\nset AUTO_RECONNECT ON\n"
            "set MAX_SERVER_RECONNECT 5\n" + STAMPS)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home),
                   TERM="xterm", LC_ALL=utf8_locale(),
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        if preload:
            env["LD_PRELOAD"] = client_preload(BINARY, preload)
        self.output = b""
        self.process = subprocess.Popen(
            [BINARY, "-d", "-n", "bxreview", *args], cwd=home, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        while True:
            data = self.process.stdout.read1(65536)
            if not data:
                return
            self.output += data

    def command(self, line):
        self.process.stdin.write(line.encode() + b"\n")
        self.process.stdin.flush()

    def stamp(self, name, count=1, timeout=15):
        """Wait for the count-th stamp of that name; return its time."""
        pattern = b"stamp-" + name.encode() + rb" (\d+) (\d+)\s*\n"
        end = time.monotonic() + timeout
        while True:
            found = re.findall(pattern, self.output)
            if len(found) >= count:
                seconds, micros = found[count - 1]
                return int(seconds) + int(micros) / 1e6
            assert self.process.poll() is None, self.output[-5000:]
            assert time.monotonic() < end, (name, count, self.output[-5000:])
            time.sleep(0.01)

    def server(self, address, name):
        """Use /SERVER; the client stamps the time just before, in one go."""
        self.command(f"/eval echo stamp-{name} $utime();server {address}")

    def close(self):
        self.process.kill()
        self.process.wait()
        self.reader.join(5)
        self.process.stdin.close()
        self.process.stdout.close()
        self.temp.cleanup()


def listen():
    """Return a listener, its address and its port."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(15)
    port = listener.getsockname()[1]
    return listener, f"127.0.0.1:{port}", port


def register(listener):
    """Accept the client and welcome it; return once it has read that."""
    conn, _ = listener.accept()
    conn.settimeout(15)
    data = b""

    def read_until(marker):
        nonlocal data
        while marker not in data:
            chunk = conn.recv(65536)
            assert chunk, data
            data += chunk

    read_until(b"USER ")
    conn.sendall(b":test.local 001 bxreview :Welcome\r\n"
                 b":test.local 004 bxreview test.local test-1 iow ovbnt\r\n"
                 b":test.local 376 bxreview :End of MOTD\r\n"
                 b"PING :welcomed\r\n")
    read_until(b"PONG ")
    return conn


def check_first(waited, what):
    assert 0 <= waited < AT_ONCE, f"{what} waited {waited:.2f} s"


def check_retry(waited, what):
    assert waited >= DELAY, f"{what} waited only {waited:.2f} s"


def startup_then_drop():
    listener, address, port = listen()
    client = Client(address)
    try:
        conn = register(listener)
        attempt = client.stamp(f"attempt-{port}")
        check_first(attempt - client.stamp("loaded"), "the connect at startup")
        conn.close()
        lost = client.stamp("lost")
        register(listener).close()
        check_retry(client.stamp(f"attempt-{port}", 2) - lost, "the reconnect")
    finally:
        client.close()
        listener.close()


def server_command():
    listener, address, port = listen()
    other, other_address, other_port = listen()
    client = Client("-N", address)
    try:
        client.stamp("loaded")
        client.server(address, "first")
        conn = register(listener)
        check_first(client.stamp(f"attempt-{port}") - client.stamp("first"),
                    "the first /SERVER")
        # A server not tried before waits all the same.
        client.server(other_address, "switch")
        register(other).close()
        check_retry(client.stamp(f"attempt-{other_port}") - client.stamp("switch"),
                    "the switch to another server")
        conn.close()
    finally:
        client.close()
        listener.close()
        other.close()


def refused_first():
    # Bound but not listening: connects are refused, nobody else gets it.
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
        client = Client(f"127.0.0.1:{port}")
        try:
            first = client.stamp(f"attempt-{port}")
            check_first(first - client.stamp("loaded"), "the refused connect")
            refused = client.stamp("refused")
            check_retry(client.stamp(f"attempt-{port}", 2) - refused,
                        "the retry after a refusal")
        finally:
            client.close()


def whole_seconds():
    """The first connect must not wait for the next second of the clock."""
    with tempfile.TemporaryDirectory(prefix="bitchx-clock-") as work:
        libs = preload_libs(work)
        if libs is None:
            report("SKIP", "clock with whole seconds: LD_PRELOAD does not work here")
            return
        library = Path(work) / "stopped_clock.so"
        subprocess.run(compiler() + ["-shared", "-fPIC",
                                     str(Path(__file__).with_name("stopped_clock.c")),
                                     "-o", str(library)] + libs, check=True)
        listener, address, port = listen()
        client = Client(address, preload=library)
        try:
            register(listener).close()
            # The preloaded clock was in use all along.
            assert client.stamp("loaded") == STOPPED, client.output
            assert client.stamp(f"attempt-{port}") == STOPPED, client.output
        finally:
            client.close()
            listener.close()


startup_then_drop()
server_command()
refused_first()
whole_seconds()
print("PASS the first connect is immediate and later ones wait CONNECT_DELAY")
