#!/usr/bin/env python3
"""/DCC FTP makes its control connection over IPv4 or not at all.

Usage: python3 tests/ftp_control_family.py source/BitchX
The FTP servers are loopback listeners.
"""
from pathlib import Path
import socket
import threading
import time

from compat import report, require
from network_regression import Client  # consumes binary path


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        if c.process.poll() is not None:
            raise AssertionError(c.output[-2500:])
        if time.monotonic() >= end:
            raise AssertionError((needle, c.output[-1500:].decode(errors="replace")))
        time.sleep(0.02)


class FtpLogin(threading.Thread):
    """An FTP server that lets one user log in, on one loopback address."""

    def __init__(self, family):
        super().__init__(daemon=True)
        self.listener = socket.socket(family)
        self.listener.bind(("::1" if family == socket.AF_INET6 else "127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.connected = threading.Event()
        self.start()

    def run(self):
        try:
            control, _ = self.listener.accept()
        except OSError:
            return
        self.connected.set()
        control.settimeout(8)
        reader = control.makefile("rb")
        control.sendall(b"220 test FTP ready\r\n")
        try:
            while line := reader.readline():
                verb = line.split()[0].lower()
                control.sendall({b"user": b"331 password please\r\n",
                                 b"pass": b"230 logged in\r\n"}.get(verb, b"200 ok\r\n"))
        except OSError:
            pass


def close(c):
    c.close()
    if c.process.returncode != 0:
        raise AssertionError(c.output[-2500:])
    require(b"ERROR: AddressSanitizer" not in c.output)
    require(b"runtime error:" not in c.output)


# A name with an IPv4 address reaches the server that listens on IPv4,
# whatever else the name resolves to.
server = FtpLogin(socket.AF_INET)
c = Client()
try:
    c.command(f"/dcc ftp localhost tester secret -p {server.port}")
    wait_output(c, b"logged in")
    require(server.connected.is_set())
finally:
    close(c)
print("PASS /DCC FTP to a host name connects to its IPv4 address", flush=True)

def rss_kb(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise AssertionError("no VmRSS")


def refusals(c, host, count, marker):
    """Refused /DCC FTP attempts with a long password; the size after them."""
    password = "p" * 1000
    for i in range(count):
        c.command(f"/dcc ftp {host} tester {password}")
    c.barrier(marker)
    return rss_kb(c.process.pid)


# A refused /DCC FTP keeps nothing it allocated for the attempt: repeated
# with a long password, it does not make the client grow.
if not Path("/proc/self/status").exists():
    report("SKIP", "1 case: no /proc to read the client's size from")
else:
    c = Client(measure_rss=True)
    try:
        # In an IPv6 build ::1 has no IPv4 address; in an IPv4 build it
        # does not resolve.  Either way the attempt is refused.
        # Warm up with a full batch so ASan has filled its bounded
        # quarantine before we measure the next batch.
        before = refusals(c, "::1", 3000, "ftp-warm")
        after = refusals(c, "::1", 3000, "ftp-repeated")
        require(after - before < 1500, (before, after))
    finally:
        close(c)
    print("PASS a refused /DCC FTP frees its password", flush=True)

# A host with only an IPv6 address is not connected to.
try:
    server = FtpLogin(socket.AF_INET6)
except OSError:
    report("SKIP", "1 case: this host has no ::1")
else:
    c = Client()
    try:
        c.command(f"/dcc ftp ::1 tester secret -p {server.port}")
        c.barrier("ftp-refused")
        wait_output(c, b"FTP")
        require(not server.connected.wait(1), "control connection made over IPv6")
        require(b"logged in" not in c.output)
    finally:
        close(c)
    print("PASS /DCC FTP to an IPv6 address is refused before connecting", flush=True)
