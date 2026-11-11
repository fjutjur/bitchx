#!/usr/bin/env python3
"""CTCP XLINK, a request for a bot link.  Loopback only.

Usage: python3 tests/xlink_auth.py /absolute/path/to/BitchX
Imports Client from network_regression.  Only BOT_PASSWD, matched
exactly, admits a request, and the DCC BOT offer goes to the sender
alone, never to nicks named in the request.
"""
import unittest

from network_regression import Client  # consumes binary path from argv


class XLink(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        # Otherwise CTCPs closer together than CTCP_DELAY are dropped,
        # and a refusal would prove nothing.
        self.client.command("/set NO_CTCP_FLOOD OFF")
        self.client.barrier("ctcp-flood-off")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def request(self, sender, text, marker):
        """Send an XLINK request; return the DCC offers it caused."""
        c = self.client
        before = len(c.received)
        c.send(b":" + sender + b"!user@host.invalid PRIVMSG bxreview :\x01XLINK "
               + text + b"\x01\r\n")
        c.barrier(marker)
        return [line for line in c.received[before:] if b"\x01DCC " in line]

    def assert_bot_mode(self, value, marker):
        c = self.client
        c.command(f"/eval echo {marker} $getset(BOT_MODE)")
        c.wait_output(marker)
        self.assertIn(f"{marker} {value}".encode(), c.output)

    def test_default_configuration_refuses(self):
        # BOT_PASSWD is unset.  A userlist password is no substitute.
        c = self.client
        c.command("/adduser peer!user@host.invalid * DCC Sesame")
        c.barrier("user-added")
        for text in (b"peer Sesame", b"peer Sesame 4567", b"peer anything"):
            self.assertEqual(self.request(b"peer", text, "refused"), [])
        self.assert_bot_mode("OFF", "default-mode")

    def test_bot_passwd_admits_only_the_sender(self):
        c = self.client
        c.command("/set BOT_PASSWD Sesame")
        c.barrier("passwd-set")
        refused = [(b"eve", b"eve sesame"), (b"eve", b"eve SESAME"),
                   (b"eve", b"eve Sesam"),
                   (b"eve", b"victim1,victim2 Sesame 4567"),
                   (b"eve", b"victim Sesame"), (b"eve", b"eve,victim Sesame")]
        for sender, text in refused:
            with self.subTest(text=text):
                self.assertEqual(self.request(sender, text, "refused"), [])
        self.assert_bot_mode("OFF", "refused-mode")
        offers = self.request(b"peer", b"peer Sesame", "accepted")
        self.assertEqual(len(offers), 1, offers)
        self.assertTrue(offers[0].startswith(b"PRIVMSG peer :\x01DCC "), offers)
        self.assert_bot_mode("ON", "accepted-mode")


if __name__ == "__main__":
    unittest.main(verbosity=2)
