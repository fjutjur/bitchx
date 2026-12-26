#!/usr/bin/env python3
"""SASL PLAIN login with an account saved by /SASL, on a full-screen client.

Usage: python3 tests/test_sasl_login.py path/to/BitchX
Needs a --with-ssl build.  /SASL ADD asks for the password, so the client
runs on a pseudo-terminal.  The peers are loopback servers with throwaway
certificates; HOME is temporary.
"""
import base64
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest

BINARY = str(Path(sys.argv.pop(1)).resolve())
PASSWORD = "hunter2 #\u00e6 %s$N"      # blanks, comment, UTF-8, format, expando


class Peer:
    """One connection.  mode: ok, fail, locked, nak, ignore."""
    def __init__(self, context, mode="ok"):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(8)
        self.port = self.sock.getsockname()[1]
        self.context, self.mode = context, mode
        self.lines, self.error = [], None
        self.registered = threading.Event()
        self.worker = threading.Thread(target=self.serve, daemon=True)
        self.worker.start()

    def serve(self):
        conn = None
        try:
            conn, _ = self.sock.accept()
            conn.settimeout(8)
            if self.context:
                conn = self.context.wrap_socket(conn, server_side=True)
            reader = conn.makefile("rb")
            held = user = False
            for raw in reader:
                line = raw.rstrip(b"\r\n").decode("latin-1")
                self.lines.append(line)
                reply = []
                if line == "CAP REQ :sasl" and self.mode != "ignore":
                    held = self.mode != "nak"
                    reply = [":srv CAP * %s :sasl" % ("ACK" if held else "NAK")]
                elif line == "AUTHENTICATE PLAIN":
                    reply = ["AUTHENTICATE +"]
                elif line.startswith("AUTHENTICATE "):
                    reply = {"ok": [":srv 900 * review!u@h acct :You are now logged in as acct",
                                    ":srv 903 * :SASL authentication successful"],
                             "fail": [":srv 904 * :SASL authentication failed"],
                             "locked": [":srv 902 * :You must use a nick assigned to you"],
                             }[self.mode]
                elif line == "CAP END":
                    held = False
                elif line.startswith("USER "):
                    user = True
                if user and not held and not self.registered.is_set():
                    reply += [":srv 001 review :Welcome", ":srv NOTICE review :registration-over"]
                    self.registered.set()
                for text in reply:
                    conn.sendall(text.encode() + b"\r\n")
        except (OSError, ssl.SSLError) as exc:
            self.error = str(exc)
        finally:
            if conn:
                conn.close()
            self.sock.close()

    def payloads(self):
        return [l[13:] for l in self.lines
                if l.startswith("AUTHENTICATE ") and l != "AUTHENTICATE PLAIN"]


class Client:
    def __init__(self, home, cert):
        self.output = bytearray()
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        env = {k: v for k, v in os.environ.items() if not k.startswith("IRC")}
        env.update(HOME=str(home), IRCLIB=str(home), TERM="xterm", LC_ALL="C.UTF-8",
                   SSL_CERT_FILE=str(cert))
        self.master = master
        self.proc = subprocess.Popen([BINARY, "-N", "-A", "-q", "-n", "review", "127.0.0.1:1"],
                                     cwd=str(home), env=env, stdin=slave, stdout=slave,
                                     stderr=slave, start_new_session=True)
        os.close(slave)
        self.mark = 0
        self.pump(lambda: b"review" in self.output, 8)
        self.command("/echo client-ready", b"client-ready")

    def pump(self, until, seconds):
        end = time.monotonic() + seconds
        while not until() and time.monotonic() < end:
            if select.select([self.master], [], [], 0.05)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.output.extend(data)
        return until()

    def type(self, text):
        self.mark = len(self.output)
        os.write(self.master, text.encode() + b"\n")

    def wait(self, marker, seconds=8):
        assert self.pump(lambda: marker in self.output[self.mark:], seconds), \
            (marker, bytes(self.output[self.mark:]))

    def command(self, text, marker):
        self.type(text)
        self.wait(marker)

    def stop(self):
        if self.proc.poll() is None:
            self.type("/quit")
            self.pump(lambda: self.proc.poll() is not None, 5)
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        os.close(self.master)


class SaslLogin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="bitchx-sasl-")
        cls.dir = Path(cls.temp.name)
        cls.cert, key = cls.dir / "cert.pem", cls.dir / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cls.cert)], check=True, capture_output=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.cert, key)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.home = Path(tempfile.mkdtemp(dir=self.dir))
        (self.home / ".BitchX").mkdir()
        self.accounts = self.home / ".BitchX" / "sasl"

    def client(self):
        c = Client(self.home, self.cert)
        self.addCleanup(c.stop)
        return c

    def write(self, text, mode=0o600):
        self.accounts.write_text(text)
        self.accounts.chmod(mode)

    def connect(self, c, peer, marker, tls=True):
        c.command("/server %s127.0.0.1:%d" % ("-SSL " if tls else "", peer.port), marker)
        self.assertTrue(peer.registered.wait(5), (peer.lines, peer.error))

    def assert_plain(self, peer, account, password):
        decoded = base64.b64decode("".join(p for p in peer.payloads() if p != "+"))
        self.assertEqual(decoded, b"\0".join((account.encode(), account.encode(), password.encode())))

    def test_add_login_reload_remove(self):
        peer = Peer(self.context)
        c = self.client()
        c.command(f"/sasl add 127.0.0.1:{peer.port} acct", b"SASL password: ")
        c.command(PASSWORD, b"saved account acct")
        self.assertEqual(self.accounts.read_text(), f"127.0.0.1 {peer.port} acct {PASSWORD}\n")
        self.assertEqual(self.accounts.stat().st_mode & 0o777, 0o600)
        c.command("/xdebug outbound", b"")
        self.connect(c, peer, b"SASL authentication successful")
        c.wait(b"registration-over")
        self.assert_plain(peer, "acct", PASSWORD)
        self.assertEqual(peer.lines.count("CAP END"), 1)
        c.command("/sasl list", f"127.0.0.1 {peer.port} acct".encode())
        # neither the prompt, /SASL LIST nor XDEBUG shows the password
        self.assertIn(b"AUTHENTICATE <hidden>", c.output)
        # typed characters are echoed one by one with cursor movements between
        text = re.sub(rb"\x1b\[[0-9;]*[A-Za-z]|\x1b\(B", b"", bytes(c.output))
        self.assertIn(b"/sasl list", text)
        self.assertNotIn(b"hunter2", text)
        self.assertNotIn(peer.payloads()[0].encode(), c.output)
        self.assertNotIn(b"NOT logged in", c.output)
        c.stop()
        self._cleanups.clear()

        # a new client uses the saved account
        peer2 = Peer(self.context)
        self.write(self.accounts.read_text().replace(str(peer.port), str(peer2.port)))
        c = self.client()
        self.connect(c, peer2, b"SASL authentication successful")
        self.assert_plain(peer2, "acct", PASSWORD)
        # ADD replaces, an empty answer cancels, REMOVE removes
        c.command(f"/sasl add 127.0.0.1:+{peer2.port} other", b"SASL password: ")
        c.command("new", b"replaced the entry")
        c.command(f"/sasl add 127.0.0.1:{peer2.port} third", b"SASL password: ")
        c.command("", b"no password given")
        self.assertEqual(self.accounts.read_text(), f"127.0.0.1 {peer2.port} other new\n")
        c.command("/sasl add irc.example.net acct", b"SASL password: ")
        c.command("x", b"saved account")
        self.assertIn("irc.example.net 6697 acct x\n", self.accounts.read_text())
        c.command("/sasl remove 127.0.0.1", b"1 account(s) removed")
        self.assertEqual(self.accounts.read_text(), "irc.example.net 6697 acct x\n")

    def test_failures_continue_and_are_reported(self):
        for mode in ("fail", "locked", "nak", "ignore"):
            with self.subTest(mode):
                peer = Peer(self.context, mode)
                self.write(f"127.0.0.1 {peer.port} acct pw\n")
                c = self.client()
                self.connect(c, peer, b"NOT logged in to 127.0.0.1 as acct")
                self.assertEqual(len(peer.payloads()), 1 if mode in ("fail", "locked") else 0)

    def test_plaintext_never_gets_credentials(self):
        peer = Peer(None)
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        self.connect(c, peer, b"credentials were not sent", tls=False)
        self.assertFalse([l for l in peer.lines if l.startswith(("CAP", "AUTH"))], peer.lines)

    def test_other_port_gets_no_credentials(self):
        peer = Peer(self.context)
        self.write("127.0.0.1 6697 acct pw\n")
        c = self.client()
        self.connect(c, peer, b"is for port 6697")
        self.assertFalse([l for l in peer.lines if l.startswith("CAP")], peer.lines)

    def test_no_account_is_silent(self):
        peer = Peer(self.context)
        c = self.client()
        self.connect(c, peer, b"registration-over")
        c.command("/echo all-done", b"all-done")
        self.assertNotIn(b"SASL", c.output)
        self.assertFalse([l for l in peer.lines if l.startswith("CAP")], peer.lines)

    def test_unsafe_or_broken_file(self):
        for text, mode, message in (
                ("127.0.0.1 {} acct pw\n", 0o644, b"chmod 600 it"),
                ("127.0.0.1 {} acct\n", 0o600, b"is not a valid entry")):
            with self.subTest(message):
                peer = Peer(self.context)
                self.write(text.format(peer.port), mode)
                c = self.client()
                self.connect(c, peer, message)
                self.assertFalse(peer.payloads())
        c.command("/sasl remove 127.0.0.1", b"nothing changed")
        c.command("/sasl add irc.example.net acct secret", b"don't type the password")

    def test_long_password_is_split(self):
        peer = Peer(self.context)
        password = "p" * 255
        self.write(f"# comment\n\n127.0.0.1\t{peer.port}  {'a' * 127} {password}\r\n")
        # The peer answers each chunk, so only look at what was sent.
        c = self.client()
        self.connect(c, peer, b"SASL authentication successful")
        c.wait(b"registration-over")
        self.assertEqual(len(peer.payloads()[0]), 400)
        self.assert_plain(peer, "a" * 127, password)


if __name__ == "__main__":
    unittest.main(verbosity=2)
