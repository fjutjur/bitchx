#!/usr/bin/env python3
"""CTCP passwords against userlist entries whose stored password is no hash.

Usage: python3 tests/checkpass_ctcp.py /absolute/path/to/BitchX
Loopback server only.  A password read from the save file at startup is
stored as written, so an old or hand-edited file can hold a field that
crypt() rejects as a salt.  Any peer whose user@host matches such an
entry reaches the comparison with one CTCP INVITE or XLINK.
"""
from pathlib import Path
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes binary path from argv

SAVED = (b"ADDUSER short!*@* * OPS,INVITE x\n"
         b"ADDUSER badsalt!*@* * OPS,INVITE !!notahash\n"
         b"ADDUSER sha!*@* * OPS,INVITE $6$salt$notdes\n")


class SavedClient(Client):
    """The fixture's client, started with a save file and without -q
    (which would skip loading it)."""
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            sav = Path(kwargs["cwd"]) / ".BitchX" / "BitchX.sav"
            sav.write_bytes(SAVED)
            return real([a for a in args if a != "-q"], **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


class CtcpPassword(unittest.TestCase):
    def setUp(self):
        self.client = SavedClient()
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

    def test_ctcp_password_with_unusable_stored_field(self):
        c = self.client
        # Otherwise only the first CTCP of a burst is looked at.
        c.command("/set NO_CTCP_FLOOD OFF")
        c.command("/userlist")
        c.barrier("listed")
        self.assertIn(b"badsalt", c.output)
        for password in (b"x", b"!!notahash", b"$6$salt$notdes", b"guess"):
            c.send(b":peer!user@host PRIVMSG bxreview :\x01IDENT peer "
                   + password + b"\x01\r\n")
            c.send(b":peer!user@host PRIVMSG bxreview :\x01INVITE #chan "
                   + password + b"\x01\r\n")
            c.send(b":peer!user@host PRIVMSG bxreview :\x01XLINK peer "
                   + password + b"\x01\r\n")
        c.barrier("ctcp-survived")
        # The field itself is not a password: nothing was accepted.
        self.assertNotIn(b"Successful", c.output)
        self.assertFalse([l for l in c.received if b"UserHost updated" in l])


if __name__ == "__main__":
    unittest.main(verbosity=2)
