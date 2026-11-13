#!/usr/bin/env python3
"""Text that reaches a printf-style format argument.  Loopback only.

Usage: python3 tests/format_args.py /absolute/path/to/BitchX
Imports Client from network_regression.  A nick given to /DC, as an alias
may pass one from a server line, and a digraph added with /DIGRAPH must be
used as text, never read as a format.  The DCC_REQUEST hook must show the
size from a DCC offer as sent.
"""
import unittest

from network_regression import Client  # consumes binary path from argv


class FormatArgs(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def test_dc_nick_is_not_a_format(self):
        c = self.client
        for nick in ("%s%s%s%s%s%s%s%s", "%n%n%n%n"):
            c.command("/dc " + nick)
            c.barrier("dc-survived")

    def test_dc_offers_chat_to_the_nick(self):
        c = self.client
        c.command("/dc peer")
        c.wait_wire(lambda line: line == b"USERHOST peer")
        # Replies are matched to requests in order; the client asked about
        # itself at registration.
        c.send(b":test.local 302 bxreview :bxreview=+user@host.invalid\r\n"
               b":test.local 302 bxreview :peer=+user@host.invalid\r\n")
        c.wait_wire(lambda line: line.startswith(b"PRIVMSG peer :\x01DCC CHAT chat "))
        c.barrier("dc-offered")

    def test_dcc_request_shows_the_offered_size(self):
        c = self.client
        # The DCC_REQUEST hook formats the 32-bit size from the peer's
        # offer with %lu; a size above 2^31 shows a wrong argument width.
        c.command("/set DCC_AUTOGET OFF")
        c.command("/on ^DCC_REQUEST * {echo DCC-REQUEST $*}")
        c.barrier("hook-ready")
        for kind, local, name in (("SEND", "GET", "big.bin"),
                                  ("RESEND", "REGET", "bigre.bin")):
            c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC {kind} {name} "
                   f"2130706433 5000 3000000000\x01\r\n".encode())
            c.barrier("offer-" + kind)
            self.assertIn(f"DCC-REQUEST peer {local} {name} 3000000000".encode(),
                          c.output, c.output[-1500:])

    def test_digraph_list_is_not_a_format(self):
        c = self.client
        # Stored as the pair "%n", which the listing prints first.
        c.command("/digraph -add n % x y")
        c.barrier("digraph-added")
        c.command("/digraph")
        c.barrier("digraph-listed")
        self.assertIn(b"%n x", c.output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
