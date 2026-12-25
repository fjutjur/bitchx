#!/usr/bin/env python3
"""Bot-link and partyline lines with missing words. Loopback only.

Usage: python3 tests/botlink_args.py /absolute/path/to/BitchX
Imports Client from network_regression.  The client offers DCC BOT and
DCC CHAT connections on 127.0.0.1 and the test connects to them, so every
line under test arrives the way a linked bot or a chat user sends it.
"""
import socket
import unittest

from network_regression import Client  # consumes binary path from argv


class Peer:
    def __init__(self, sock):
        self.sock = sock
        self.data = b""

    def send(self, line):
        self.sock.sendall(line + b"\n")

    def read_until(self, marker, timeout=5):
        """Return everything received up to and including marker."""
        self.sock.settimeout(timeout)
        while marker not in self.data:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise AssertionError((marker, self.data))
            if not chunk:
                raise AssertionError(("closed", marker, self.data))
            self.data += chunk
        seen, self.data = self.data.split(marker, 1)
        return seen + marker


class BotLink(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        # the partyline is only open in bot mode, with a password
        self.client.command("/set BOT_PASSWD sesame")
        self.client.command("/set BOT_MODE ON")
        self.a = self.offered("bot", "peera")
        self.b = self.offered("bot", "peerb")
        self.client.barrier("linked")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def offered(self, kind, nick):
        """Have the client offer a DCC BOT or CHAT link and connect to it."""
        c = self.client
        c.command(f"/dcc {kind} {nick}")
        offer = c.wait_wire(lambda line: line.startswith(b"PRIVMSG " + nick.encode()
                                                         + b" :\x01DCC "))
        port = int(offer.rstrip(b"\x01").split()[-1])
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(sock.close)
        return Peer(sock)

    def forwarded(self, lines):
        """Send lines from bot A; return what bot B was sent because of them."""
        for line in lines:
            self.a.send(line)
        self.a.send(b"join endbot endnick")
        seen = self.b.read_until(b"join endbot endnick 0\n")
        return seen[:-len(b"join endbot endnick 0\n")]

    def test_local_name_is_not_prefixed_with_stack_contents(self):
        # Leave non-zero bytes where the handlers' buffers will be.
        self.assertIn(b"X" * 600, self.forwarded(
            [b"chan peera 0 someone@peera " + b"X" * 700]))
        self.assertEqual(self.forwarded([b"who asker other 0"]),
                         b"who asker@bxreview other 0\n")
        self.assertEqual(self.forwarded([b"command asker other /echo relayed"]),
                         b"command asker@bxreview other /echo relayed\n")
        self.assertEqual(self.forwarded([b"whom asker nick bot rest"]),
                         b"whom asker@bxreview nick bot rest\n")
        # A name that already carries its bot is passed on untouched.
        self.assertEqual(self.forwarded([b"who asker@peera other 0"]),
                         b"who asker@peera other 0\n")

    def test_short_lines_from_a_linked_bot(self):
        seen = self.forwarded([b"join", b"join onlybot", b"part", b"part onlybot",
                               b"zapf-broad", b"zapf-broad onlybot",
                               b"who", b"who asker", b"who asker bxreview",
                               b"whom", b"command", b"command asker",
                               b"priv", b"boot", b"privmsg", b"zapf", b"chan"])
        self.assertEqual(seen, b"")
        # "whom" normally ends early: the missing words are forwarded empty.
        seen = self.forwarded([b"whom 5:user@peera"])
        self.assertEqual(seen, b"whom 5:user@peera   \n")
        self.client.barrier("short-lines-survived")
        self.assertNotIn(b"(null)", self.client.output)

    def test_partyline_user_without_userhost(self):
        # No USERHOST reply is ever sent, so the chat has no user@host.
        chat = self.offered("chat", "peerc")
        chat.send(b".chat sesame")
        chat.read_until(b"TwilightZone")
        self.b.read_until(b"join bxreview peerc 0\n")
        self.a.send(b"who asker bxreview 0")
        self.client.barrier("who-answered")
        self.a.sock.settimeout(1)
        try:
            while b"Unknown" not in self.a.data and b"(null)" not in self.a.data:
                chunk = self.a.sock.recv(65536)
                if not chunk:
                    break
                self.a.data += chunk
        except socket.timeout:
            pass
        self.assertIn(b"priv bxreview asker@bxreview peerc", self.a.data)
        self.assertNotIn(b"(null)", self.a.data)
        self.assertIn(b"Unknown", self.a.data)

    def test_userlist_member_sends_commands_without_a_target(self):
        c = self.client
        c.command("/adduser peerd!user@host * DCC,INVITE")
        c.barrier("user-added")
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.send(f":peerd!user@host PRIVMSG bxreview :\x01DCC CHAT chat 2130706433 {port}\x01\r\n".encode())
        c.barrier("chat-offered")
        c.command("/dcc chat peerd")
        sock, _ = listener.accept()
        self.addCleanup(sock.close)
        chat = Peer(sock)
        chat.send(b".chat sesame")
        chat.read_until(b"TwilightZone")
        c.barrier("on-partyline")
        before = len(c.received)
        chat.send(b".msg")
        chat.send(b".say")
        chat.send(b".invite  ")
        chat.send(b".msg target-nick text after the target")
        line = c.wait_wire(lambda line: line.startswith(b"PRIVMSG "))
        self.assertEqual(line, b"PRIVMSG target-nick :text after the target")
        c.barrier("commands-done")
        # (.msg ends its line twice, which leaves an empty one.)
        sent = [l for l in c.received[before:]
                if l and not l.startswith((b"PING ", b"PONG "))]
        # Nothing but the one complete .msg reached the server: no
        # "(null)" target, and no USERHOST lookup for an invite of nobody.
        self.assertEqual(sent, [b"PRIVMSG target-nick :text after the target"])
        # A complete .invite does look its target up.
        chat.send(b".invite guest")
        c.wait_wire(lambda line: line == b"USERHOST guest")


if __name__ == "__main__":
    unittest.main(verbosity=2)
