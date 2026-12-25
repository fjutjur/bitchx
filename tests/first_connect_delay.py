#!/usr/bin/env python3
"""CONNECT_DELAY separates reconnects and does not hold up the first connect.

Usage: python3 tests/first_connect_delay.py /absolute/path/to/BitchX
With CONNECT_DELAY at DELAY seconds, the client must connect at once to a
server named on the command line, and to one named with /SERVER in a client
started without a connection.  After the server drops it, and after a first
attempt that is refused, the next attempt must wait for the delay.
"""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import utf8_locale

BINARY = str(Path(sys.argv[1]).resolve())
DELAY = 4
# Well below DELAY, with room for a slow machine.
AT_ONCE = 2


class Client:
    def __init__(self, *args):
        self.temp = tempfile.TemporaryDirectory(prefix="bitchx-delay-")
        home = Path(self.temp.name)
        (home / ".BitchX").mkdir(mode=0o700)
        (home / ".bitchxrc").write_text(
            f"set CONNECT_DELAY {DELAY}\nset AUTO_RECONNECT ON\n"
            "set MAX_SERVER_RECONNECT 5\necho settings-loaded\n")
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home),
                   TERM="xterm", LC_ALL=utf8_locale(),
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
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

    def wait_output(self, marker, count=1, timeout=15):
        """Wait until marker has been printed count times; return the time."""
        end = time.monotonic() + timeout
        while self.output.count(marker) < count:
            assert self.process.poll() is None, self.output[-5000:]
            assert time.monotonic() < end, (marker, count, self.output[-5000:])
            time.sleep(0.01)
        return time.monotonic()

    def close(self):
        self.process.kill()
        self.process.wait()
        self.reader.join(5)
        self.process.stdin.close()
        self.process.stdout.close()
        self.temp.cleanup()


def listen():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(15)
    return listener, f"127.0.0.1:{listener.getsockname()[1]}"


def register(listener):
    """Accept the client and welcome it; return the socket and accept time."""
    conn, _ = listener.accept()
    accepted = time.monotonic()
    conn.settimeout(15)
    data = b""
    while b"USER " not in data:
        chunk = conn.recv(65536)
        assert chunk, data
        data += chunk
    conn.sendall(b":test.local 001 bxreview :Welcome\r\n"
                 b":test.local 004 bxreview test.local test-1 iow ovbnt\r\n"
                 b":test.local 376 bxreview :End of MOTD\r\n")
    return conn, accepted


def check_first(waited, what):
    assert waited < AT_ONCE, f"{what} waited {waited:.2f} s"


def check_retry(waited, what):
    # The client's clock starts a little before the time seen here.
    assert waited > DELAY - 0.5, f"{what} waited only {waited:.2f} s"


def startup_then_drop():
    listener, address = listen()
    client = Client(address)
    try:
        started = client.wait_output(b"settings-loaded")
        conn, accepted = register(listener)
        check_first(accepted - started, "the connect at startup")
        client.command("/eval echo $toupper(registered)")
        client.wait_output(b"REGISTERED")
        dropped = time.monotonic()
        conn.close()
        conn, accepted = register(listener)
        check_retry(accepted - dropped, "the reconnect")
        conn.close()
    finally:
        client.close()
        listener.close()


def server_command():
    listener, address = listen()
    client = Client("-N", address)
    try:
        client.wait_output(b"settings-loaded")
        client.command("/eval echo $toupper(ready)")
        client.wait_output(b"READY")
        asked = time.monotonic()
        client.command(f"/server {address}")
        conn, accepted = register(listener)
        check_first(accepted - asked, "the first /SERVER")
        conn.close()
    finally:
        client.close()
        listener.close()


def refused_first():
    # Bound but not listening: connects are refused, nobody else gets it.
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{closed.getsockname()[1]}"
        client = Client(address)
        try:
            started = client.wait_output(b"settings-loaded")
            first = client.wait_output(b"Connecting to port")
            check_first(first - started, "the refused connect")
            second = client.wait_output(b"Connecting to port", 2)
            check_retry(second - first, "the retry after a refusal")
        finally:
            client.close()


startup_then_drop()
server_command()
refused_first()
print("PASS the first connect is immediate and reconnects wait CONNECT_DELAY")
