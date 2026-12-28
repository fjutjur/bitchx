#!/usr/bin/env python3
"""SASL PLAIN login with /SERVER -SASL, on a full-screen client.

Usage: python3 tests/test_sasl_login.py path/to/BitchX
Needs a --with-ssl build.  The client asks for the password, so it runs on
a pseudo-terminal.  The peers are loopback servers with throwaway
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
    """A server for several connections, one at a time.  modes: how each
    treats SASL, the last one also for any that follow.
    ok, fail, locked, nak, ignore; notreg answers CAP with 451, banned
    with 465; silent never answers it and keeps waiting.  Denied answers
    USER with 463, with or without a SASL request."""
    def __init__(self, context, *modes):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.context, self.modes = context, modes or ("ok",)
        self.connections, self.closed = [], []      # lines of each; ended ones
        self.registered = []
        threading.Thread(target=self.serve, daemon=True).start()

    @property
    def lines(self):
        return self.connections[-1] if self.connections else []

    def close(self):
        # wakes up accept(), which close() does not
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def drop(self):
        self.conn.shutdown(socket.SHUT_RDWR)

    def serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            n = len(self.connections)
            self.connections.append([])
            conn.settimeout(20)
            try:
                if self.context:
                    conn = self.context.wrap_socket(conn, server_side=True)
                self.conn = conn
                self.talk(conn, n, self.modes[min(n, len(self.modes) - 1)])
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()
                self.closed.append(n)

    def talk(self, conn, n, mode):
        held = user = False
        for raw in conn.makefile("rb"):
            line = raw.rstrip(b"\r\n").decode("latin-1")
            self.connections[n].append(line)
            reply = []
            if mode == "denied":
                if line.startswith("USER "):
                    reply = [":srv 463 * :Your host is not allowed"]
            elif line == "CAP REQ :sasl" and mode == "notreg":
                reply = [":srv 451 * :You have not registered"]
            elif line == "CAP REQ :sasl" and mode == "banned":
                reply = [":srv 465 * :You are banned from this server"]
            elif line == "CAP REQ :sasl" and mode == "silent":
                held = True
            elif line == "CAP REQ :sasl" and mode != "ignore":
                held = True
                reply = [":srv CAP * %s :sasl" % ("NAK" if mode == "nak" else "ACK")] * 2
            elif line == "AUTHENTICATE PLAIN":
                reply = ["AUTHENTICATE +"] * 2
            elif line.startswith("AUTHENTICATE ") and len(line) != 413:
                reply = {"ok": [":srv 900 * review!u@h acct :You are now logged in as acct",
                                ":srv 903 * :SASL authentication successful"],
                         "fail": [":srv 904 * :SASL authentication failed"],
                         "locked": [":srv 902 * :You must use a nick assigned to you"],
                         }[mode]
            elif line == "CAP END":
                held = False
            elif line.startswith("USER "):
                user = True
            if user and not held and n not in self.registered:
                reply += [":srv 001 review :Welcome", ":srv NOTICE review :registration-over"]
                self.registered.append(n)
            for text in reply:
                conn.sendall(text.encode() + b"\r\n")

    def payloads(self):
        return [l[13:] for l in self.lines
                if l.startswith("AUTHENTICATE ") and l != "AUTHENTICATE PLAIN"]


class Client:
    def __init__(self, home, cert, servers):
        self.output = bytearray()
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        env = {k: v for k, v in os.environ.items() if not k.startswith("IRC")}
        env.update(HOME=str(home), IRCLIB=str(home), TERM="xterm", LC_ALL="C.UTF-8",
                   SSL_CERT_FILE=str(cert))
        self.master = master
        self.proc = subprocess.Popen([BINARY, "-N", "-A", "-q", "-n", "review", *servers],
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
        if not self.pump(lambda: marker in self.output[self.mark:], seconds):
            raise AssertionError((marker, bytes(self.output[self.mark:])))

    def command(self, text, marker):
        self.type(text)
        self.wait(marker)

    def stop(self):
        if self.master < 0:
            return
        if self.proc.poll() is None:
            self.type("/quit")
            self.pump(lambda: self.proc.poll() is not None, 5)
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait()
        os.close(self.master)
        self.master = -1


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

    def client(self, *peers):
        servers = [f"127.0.0.1:{'+' if p.context else ''}{p.port}" for p in peers]
        c = Client(self.home, self.cert, servers or ["127.0.0.1:1"])
        self.addCleanup(c.stop)
        return c

    def write(self, text, mode=0o600):
        self.accounts.write_text(text)
        self.accounts.chmod(mode)

    def peer(self, *modes, tls=True):
        p = Peer(self.context if tls else None, *modes)
        self.addCleanup(p.close)
        return p

    def until(self, c, condition, what, seconds=8):
        self.assertTrue(c.pump(condition, seconds), (what, bytes(c.output[-3000:])))

    def settle(self, c):
        c.command("/echo all-done", b"all-done")

    def assert_plain(self, peer, account, password):
        self.assertEqual(peer.lines.count("AUTHENTICATE PLAIN"), 1)
        decoded = base64.b64decode("".join(p for p in peer.payloads() if p != "+"))
        self.assertEqual(decoded, b"\0".join((account.encode(), account.encode(), password.encode())))

    @staticmethod
    def shown(c):
        # typed characters are echoed one by one with cursor movements between
        return re.sub(rb"\x1b\[[0-9;]*[A-Za-z]|\x1b\(B", b"", bytes(c.output))

    def test_password_is_asked_once(self):
        peer = self.peer()
        c = self.client()
        c.command("/xdebug outbound", b"")
        c.command(f"/server -ssl -sasl acct 127.0.0.1:{peer.port}", b"SASL password: ")
        self.assertEqual(peer.registered, [])
        self.assertFalse(peer.payloads())
        # ^U puts what it deletes in the cut buffer, but not a password
        c.command("zebra\x15" + PASSWORD, b"registration-over")
        self.assertEqual(peer.registered, [1])
        self.assert_plain(peer, "acct", PASSWORD)
        self.assertEqual(peer.lines.count("CAP END"), 1)
        c.type("/echo yank=\x19=yank $U")
        self.settle(c)
        # kept for a reconnect, nowhere else
        c.command("/reconnect", b"registration-over")
        self.assertEqual(peer.registered, [1, 2])
        self.assert_plain(peer, "acct", PASSWORD)
        self.assertFalse(self.accounts.exists())
        text = self.shown(c)
        self.assertEqual(text.count(b"enter the password"), 1)
        self.assertIn(b"AUTHENTICATE <hidden>", text)
        self.assertIn(b"yank=", text)
        self.assertNotIn(b"hunter2", text)
        self.assertNotIn(b"zebra", text)
        self.assertNotIn(peer.payloads()[0].encode(), c.output)
        self.assertNotIn(b"NOT logged in", text)

    def test_empty_password_cancels(self):
        peer = self.peer()
        c = self.client()
        c.command(f"/server -sasl acct 127.0.0.1:{peer.port}", b"SASL password: ")
        c.command("", b"no password given")
        self.settle(c)
        self.assertEqual(len(peer.connections), 1)
        self.assertEqual(peer.registered, [])

    def test_savepass_and_nosasl(self):
        peer = self.peer("fail", "fail", "ok")
        c = self.client()
        where = f"127.0.0.1:{peer.port}"
        c.command(f"/server -savepass -sasl acct -ssl {where}", b"SASL password: ")
        c.command("wrong", b"did not accept the password")
        self.settle(c)
        self.assertFalse(self.accounts.exists())        # only one that worked
        c.command(f"/server -ssl {where}", b"SASL password: ")
        c.command(PASSWORD, b"saved account acct")
        self.assertEqual(self.accounts.read_text(), f"127.0.0.1 {peer.port} acct {PASSWORD}\n")
        self.assertEqual(self.accounts.stat().st_mode & 0o777, 0o600)
        c.stop()

        # a new client uses it without being told, until it is removed
        c = self.client()
        c.command(f"/server -ssl {where}", b"registration-over")
        self.assert_plain(peer, "acct", PASSWORD)
        c.command(f"/server -nosasl 127.0.0.1:+{peer.port}", b"1 saved account(s)")
        self.assertEqual(self.accounts.read_text(), "")
        c.command("/reconnect", b"registration-over")
        self.assertFalse([l for l in peer.lines if l.startswith("CAP")], peer.lines)
        self.assertNotIn(b"hunter2", self.shown(c))

    def test_failure_disconnects(self):
        for mode in ("fail", "locked", "nak", "ignore", "notreg"):
            with self.subTest(mode):
                peer = self.peer(mode)
                self.write(f"127.0.0.1 {peer.port} acct pw\n")
                c = self.client()
                c.command("/set auto_reconnect on", b"AUTO_RECONNECT")
                c.command("/set connect_delay 0", b"CONNECT_DELAY")
                c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL: disconnected")
                self.until(c, lambda: peer.closed, "connection still open")
                # and stays away
                c.pump(lambda: len(peer.connections) > 1, 1.5)
                self.assertEqual(len(peer.connections), 1)
                self.assertEqual(peer.lines.count("CAP REQ :sasl"), 1, peer.lines)
                self.assertNotIn("CAP END", peer.lines)
                self.assertEqual(peer.registered, [0] if mode in ("ignore", "notreg") else [])
                self.assertFalse([l for l in peer.lines if l.startswith(("JOIN", "MODE"))])
                c.stop()

    def test_stay_keeps_the_connection(self):
        for mode in ("fail", "locked", "nak", "ignore", "notreg"):
            with self.subTest(mode):
                peer = self.peer(mode)
                self.write(f"stay 127.0.0.1 {peer.port} acct pw\n")
                c = self.client()
                c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
                self.assertIn(b"NOT logged in to 127.0.0.1", self.shown(c))
                self.settle(c)
                self.assertEqual(peer.closed, [])
                self.assertEqual(peer.lines.count("CAP REQ :sasl"), 1, peer.lines)
                self.assertEqual(peer.lines.count("CAP END"), 0 if mode in ("ignore", "notreg") else 1)
                c.stop()
        # the same from the command
        peer = self.peer("nak")
        c = self.client()
        c.command(f"/server -sasl acct -stay 127.0.0.1:{peer.port}", b"registration-over")
        self.assertIn(b"NOT logged in", self.shown(c))

    def test_plaintext_never_gets_the_password(self):
        peer = self.peer(tls=False)
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.command(f"/server 127.0.0.1:{peer.port}", b"SASL: disconnected")
        self.assertIn(b"needs TLS", self.shown(c))
        self.assertFalse([l for l in peer.lines if l.startswith(("CAP", "AUTH"))], peer.lines)

    def test_broken_file_later_or_for_this_server(self):
        # The server is known to need a login, so none without.
        peer = self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        self.write("nonsense\n")
        c.command("/reconnect", b"SASL: disconnected")
        self.assertIn(b"line 1 of", self.shown(c))
        self.assertFalse([l for l in peer.lines if l.startswith("CAP")], peer.lines)
        c.stop()
        for line in ("127.0.0.1 {} my acct\x01", "127.0.0.1 {}", "stay 127.0.0.1 {}x acct",
                     "127.0.0.1:{} acct pw", "[127.0.0.1]:+{} acct pw", "127.0.0.1,{} acct pw",
                     "STAY 127.0.0.1 {} acct pw", "[127.0.0.1] {} acct pw",
                     "+127.0.0.1 {0} acct pw", "127.0.0.1:{0} {0} acct pw", "127.0.0.1:{} 12345 pw"):
            with self.subTest(line):
                self.write(line.format(peer.port) + "\n")
                c = self.client()
                c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL: disconnected")
                # the account can still be given by command
                c.command(f"/server -sasl acct 127.0.0.1:{peer.port}", b"SASL password: ")
                c.type("")
                c.stop()

    def test_stay_tries_a_saved_password_again(self):
        peer = self.peer("fail", "ok")
        self.write(f"stay 127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        c.command("/reconnect", b"SASL authentication successful")
        self.assertNotIn(b"enter the password", self.shown(c))

    def test_stay_does_not_replace_a_typed_password(self):
        peer = self.peer("fail", "ok")
        self.write(f"127.0.0.1 {peer.port} acct stale\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL: disconnected")
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL password: ")
        c.command("typed", b"registration-over")
        self.write(f"stay 127.0.0.1 {peer.port} acct stale\n")
        c.command("/reconnect", b"registration-over")
        self.assert_plain(peer, "acct", "typed")

    def test_ban_does_not_lead_to_a_server_without_a_login(self):
        peer, other = self.peer("banned"), self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.command("/set connect_delay 0", b"CONNECT_DELAY")
        c.command(f"/server -ssl -add 127.0.0.1:{peer.port}", b"ssl connection")
        c.command(f"/server -ssl -add 127.0.0.1:{other.port}", b"ssl connection")
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"not going on to the next server")
        c.pump(lambda: other.connections, 1.5)
        self.assertEqual(other.connections, [])

    def denied(self, *peers, start=0, hook=None):
        c = self.client(*peers)
        c.command("/set auto_reconnect on", b"AUTO_RECONNECT")
        c.command("/set connect_delay 0", b"CONNECT_DELAY")
        if hook:
            c.type(f'/on +463 "*" {{{hook}}}')
            self.settle(c)
        c.command(f"/server {start}", b"Your host is not allowed")
        refused = peers[start]
        self.until(c, lambda: refused.closed, "463 did not close the connection")
        return c

    def assert_no_retry(self, c, peer, *others):
        c.pump(lambda: len(peer.connections) > 1 or any(p.connections for p in others), 1.5)
        self.settle(c)
        self.assertEqual(len(peer.connections), 1)
        for other in others:
            self.assertEqual(other.connections, [])

    def test_463_fails_over_to_tls(self):
        peer, other = self.peer("denied"), self.peer()
        c = self.denied(peer, other)
        self.until(c, lambda: other.registered, "no TLS failover after 463")
        self.assertEqual(len(peer.connections), 1)

    def test_463_hook_moves_the_refused_server(self):
        unused, peer, other = self.peer(), self.peer("denied"), self.peer()
        c = self.denied(unused, peer, other, start=1, hook="server -delete 0")
        self.assertIn(b"Deleting server [0]", c.output)
        self.until(c, lambda: other.registered, "no failover after server renumbering")

    def test_463_does_not_downgrade_to_plaintext(self):
        peer, plain = self.peer("denied"), self.peer(tls=False)
        c = self.denied(peer, plain)
        self.assert_no_retry(c, peer, plain)

    def test_463_requires_another_login(self):
        peer, other = self.peer("denied"), self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.denied(peer, other)
        self.assertIn("CAP REQ :sasl", peer.lines)
        self.assert_no_retry(c, peer, other)

    def test_463_wraps_to_another_required_login(self):
        peer, other = self.peer("denied"), self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n127.0.0.1 {other.port} next secret\n")
        c = self.denied(other, peer, start=1)
        self.until(c, lambda: other.registered, "no SASL failover after 463")
        self.assert_plain(other, "next", "secret")

    def test_463_does_not_retry_the_only_server(self):
        peer = self.peer("denied")
        c = self.denied(peer)
        self.assert_no_retry(c, peer)

    def test_463_stops_after_both_servers_refuse(self):
        first, second = self.peer("denied"), self.peer("denied")
        c = self.denied(first, second)
        self.until(c, lambda: second.closed, "second refusal did not close")
        self.assert_no_retry(c, first)
        self.assertEqual(len(second.connections), 1)
        c.command("/server", b"Primary server: <None>")

    def test_463_explicit_retry_restores_failover(self):
        first = self.peer("denied", "ok", tls=False)
        second = self.peer("denied", tls=False)
        c = self.denied(first)
        c.command("/server 0", b"registration-over")
        c.command(f"/server 127.0.0.1:{second.port}", b"Your host is not allowed")
        self.until(c, lambda: first.registered == [1, 2], "retry did not restore eligibility")

    def test_463_preserves_server_in_second_window(self):
        # Hold registration on the primary until window 2 is connected.
        first, healthy, spare = self.peer("silent"), self.peer(), self.peer()
        self.write("".join(f"127.0.0.1 {p.port} acct pw\n" for p in (first, healthy, spare)))
        c = self.client(first, healthy, spare)
        c.command("/set connect_delay 0", b"CONNECT_DELAY")
        c.type("/server 0")
        self.until(c, lambda: "CAP REQ :sasl" in first.lines, "primary did not start login")
        c.type("/window new")
        c.command("/server +1", b"registration-over")
        first.conn.sendall(b":srv 463 * :Your host is not allowed\r\n")
        self.until(c, lambda: first.closed, "463 did not close the primary")
        self.assert_no_retry(c, first, spare)
        self.assertEqual(healthy.closed, [])
        c.type("/quote PING :window-two")
        self.until(c, lambda: "PING :window-two" in healthy.lines, "window 2 lost its server")

    def test_463_keeps_pending_hook_connection(self):
        first, chosen, spare = self.peer("denied"), self.peer(), self.peer()
        c = self.denied(first, chosen, spare, hook="server +1")
        self.until(c, lambda: chosen.registered, "hook connection did not register")
        self.assert_no_retry(c, first, spare)
        self.assertEqual(chosen.registered, [0])
        self.assertEqual(chosen.closed, [])
        c.type("/quote PING :hook-server")
        self.until(c, lambda: "PING :hook-server" in chosen.lines, "lost hook connection")

    def test_wrong_saved_password_is_asked_for(self):
        peer = self.peer("fail", "fail", "ok")
        self.write(f"127.0.0.1 {peer.port} acct stale\n")
        c = self.client()
        where = f"127.0.0.1:{peer.port}"
        c.command(f"/server -ssl {where}", b"SASL: disconnected")
        c.command(f"/server -sasl acct -savepass {where}", b"SASL password: ")
        c.command("fresh", b"saved account acct")
        self.assertEqual(self.accounts.read_text(), f"127.0.0.1 {peer.port} acct fresh\n")
        self.assert_plain(peer, "acct", "fresh")

    def test_hook_that_deletes_a_server(self):
        # The refnums move while the password is on its way.
        peer, other = self.peer(), self.peer()
        account, password = "a" * 100, "p" * 250        # two lines
        self.write(f"127.0.0.1 {peer.port} {account} {password}\n")
        c = self.client()
        c.command(f"/server -ssl -add 127.0.0.1:{peer.port}", b"ssl connection")
        c.command(f"/server -ssl -add 127.0.0.1:{other.port}", b"ssl connection")
        c.command(f"/server -ssl +127.0.0.1:{other.port}", b"registration-over")
        c.type('/on send_to_server "*" {if ([$2]==[AUTHENTICATE]) '
               '{if ([$3]!=[PLAIN]) {/server -delete 0}}}')
        self.settle(c)
        c.type("/window new")
        self.settle(c)
        c.type(f"/server -ssl +127.0.0.1:{peer.port}")
        self.until(c, lambda: any(l == "CAP END" for l in peer.lines), "no login")
        # the hook did run: the peer was entry 1
        c.command("/server", b" 0) 127.0.0.1 %d" % peer.port)
        self.assertEqual(len(peer.payloads()), 2)
        self.assert_plain(peer, account, password)
        self.assertFalse([l for l in other.lines if l.startswith("AUTH")], other.lines)

    def test_no_replacement_without_a_login(self):
        peer, other = self.peer(), self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.command(f"/server -ssl -add 127.0.0.1:{other.port}", b"ssl connection")
        c.command("/set auto_reconnect on", b"AUTO_RECONNECT")
        c.command("/set connect_delay 0", b"CONNECT_DELAY")
        c.command("/set max_server_reconnect 1", b"MAX_SERVER_RECONNECT")
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        peer.close()
        peer.drop()
        c.pump(lambda: other.connections, 3)
        self.assertEqual(other.connections, [])

    def test_nosasl_during_the_login(self):
        peer = self.peer("silent")
        self.write(f"127.0.0.1 {peer.port} acct pw\n")
        c = self.client()
        c.type(f"/server -ssl 127.0.0.1:{peer.port}")
        self.until(c, lambda: "CAP REQ :sasl" in peer.lines, "no CAP REQ")
        c.command(f"/server -nosasl 127.0.0.1:{peer.port}", b"1 saved account(s)")
        self.until(c, lambda: peer.closed, "connection still open")
        self.assertEqual(peer.registered, [])

    def test_other_port_and_no_account(self):
        peer = self.peer()
        self.write("127.0.0.1 6697 acct pw\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        self.settle(c)
        self.assertNotIn(b"SASL", c.output)
        self.assertFalse([l for l in peer.lines if l.startswith("CAP")], peer.lines)

    def test_unsafe_file(self):
        peer = self.peer()
        self.write(f"127.0.0.1 {peer.port} acct pw\n", 0o644)
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL: disconnected")
        self.assertIn(b"chmod 600 it", self.shown(c))
        self.assertFalse(peer.payloads())
        # the file's password stays unused, but one can be typed
        c.command(f"/server -sasl other 127.0.0.1:{peer.port}", b"SASL password: ")
        c.command("typed", b"registration-over")
        self.assert_plain(peer, "other", "typed")

    def test_broken_file_is_reported_once(self):
        peer = self.peer()
        self.write("nonsense\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        self.assertIn(b"line 1 of", self.shown(c))
        c.command("/reconnect", b"registration-over")
        self.settle(c)
        self.assertEqual(self.shown(c).count(b"is not a valid entry"), 1)

    def test_saved_account_without_password(self):
        peer = self.peer()
        self.write(f"127.0.0.1 {peer.port} acct\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"SASL password: ")
        c.command(PASSWORD, b"registration-over")
        self.assert_plain(peer, "acct", PASSWORD)
        c.command("/reconnect", b"registration-over")
        self.assertEqual(self.shown(c).count(b"enter the password"), 1)
        self.assertEqual(self.accounts.read_text(), f"127.0.0.1 {peer.port} acct\n")

    def test_long_password_is_split(self):
        peer = self.peer()
        password = "p" * 255
        self.write(f"# comment\n\n127.0.0.1\t{peer.port}  {'a' * 127} {password}\r\n")
        c = self.client()
        c.command(f"/server -ssl 127.0.0.1:{peer.port}", b"registration-over")
        self.assertEqual(len(peer.payloads()[0]), 400)
        self.assert_plain(peer, "a" * 127, password)

    def test_usage(self):
        c = self.client()
        c.command("/server -sasl", b"needs an account name")
        c.command("/server -sasl -ssl irc.example.net", b"needs an account name")
        c.command("/server -stay irc.example.net", b"go with -SASL")
        c.command("/server -nosasl", b"Usage: /SERVER -NOSASL")
        c.command("/server -nosasl irc.example.net", b"no account for irc.example.net")


if __name__ == "__main__":
    unittest.main(verbosity=2)
