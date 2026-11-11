#!/usr/bin/env python3
"""/DCC FTP makes its control connection over IPv4 or not at all.

Usage: python3 tests/ftp_control_family.py source/BitchX
The FTP servers are loopback listeners.
"""
import socket
import threading
import time

from compat import report
from network_regression import Client  # consumes binary path


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, (needle, c.output[-1500:].decode(errors="replace"))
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
    assert c.process.returncode == 0, c.output[-2500:]
    assert b"ERROR: AddressSanitizer" not in c.output
    assert b"runtime error:" not in c.output


# A name with an IPv4 address reaches the server that listens on IPv4,
# whatever else the name resolves to.
server = FtpLogin(socket.AF_INET)
c = Client()
try:
    c.command(f"/dcc ftp localhost tester secret -p {server.port}")
    wait_output(c, b"logged in")
    assert server.connected.is_set()
finally:
    close(c)
print("PASS /DCC FTP to a host name connects to its IPv4 address", flush=True)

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
        assert not server.connected.wait(1), "control connection made over IPv6"
        assert b"logged in" not in c.output
    finally:
        close(c)
    print("PASS /DCC FTP to an IPv6 address is refused before connecting", flush=True)
