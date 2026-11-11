#!/usr/bin/env python3
"""CTCP passwords against userlist entries whose stored password is no hash.

Usage: python3 tests/checkpass_ctcp.py /absolute/path/to/BitchX
Loopback server only.  A password read from the save file at startup is
stored as written, so an old or hand-edited file can hold a field that
crypt() rejects as a salt.  Any peer whose user@host matches such an
entry reaches the comparison with one CTCP INVITE or XLINK.

Every stored field gets a client of its own, with one entry whose host
matches the sender for the handler under test: the userlist search only
compares passwords for the best host match.  Each handler also has a
positive control, so that "nothing was accepted" is known to be visible
in what the test watches: the lines the client sends to the server.
"""
from pathlib import Path
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes binary path from argv

# crypt("secret", "ab") with the traditional DES method.
SECRET_HASH = b"abNANd1rDfiNc"
# Too short for a salt, salts crypt() rejects, a hash type that needs a
# longer salt, and the value stored when no hash could be made.
UNUSABLE = (b"x", b"!!notahash", b"::colons", b"$6$salt$", b"*", b"*0")


class SavedClient(Client):
    """The fixture's client, started with a save file and without -q
    (which would skip loading it)."""
    def __init__(self, saved):
        real = subprocess.Popen

        def popen(args, **kwargs):
            sav = Path(kwargs["cwd"]) / ".BitchX" / "BitchX.sav"
            sav.write_bytes(saved)
            return real([a for a in args if a != "-q"], **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real
        self.markers = 0
        # Otherwise only the first CTCP of a burst is looked at.
        self.command("/set NO_CTCP_FLOOD OFF")
        self.sync()

    def sync(self):
        self.markers += 1
        self.barrier(f"sync-{self.markers}")

    def op_channel(self, channel=b"#chan"):
        """Be a channel operator there, as CTCP INVITE requires.  The
        client learns who is on a channel, and their status, from WHO."""
        self.send(b":bxreview!u@h JOIN :" + channel + b"\r\n"
                  b":test.local 352 bxreview " + channel
                  + b" u h test.local bxreview H@ :0 review\r\n"
                  b":test.local 315 bxreview " + channel + b" :End of WHO\r\n")
        self.sync()

    def sent_after(self, data):
        """Send server lines; return what the client sent because of them."""
        before = len(self.received)
        self.send(data)
        self.sync()
        return [line for line in self.received[before:]
                if not line.startswith((b"PING ", b"PONG "))]

    def ctcp(self, text, sender=b"peer!user@host"):
        return self.sent_after(b":" + sender + b" PRIVMSG bxreview :\x01"
                               + text + b"\x01\r\n")


class CtcpPassword(unittest.TestCase):
    def start(self, saved):
        client = SavedClient(saved)
        self.addCleanup(self.finish, client)
        return client

    def finish(self, c):
        if getattr(c, "finished", False):
            return
        c.finished = True
        if c.process.poll() is None:
            c.command("/quit regression complete")
        try:
            c.process.wait(timeout=5)
        finally:
            c.close()
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    @staticmethod
    def attempts(field):
        """Passwords a peer would try against a stored field."""
        return (field, b"*", b"secret", b"")

    # CTCP INVITE: the sender's user@host is looked up; success is an
    # INVITE for the sender on the wire.
    def invited(self, c, password):
        text = b"INVITE #chan" + (b" " + password if password else b"")
        return [l for l in c.ctcp(text) if l.startswith(b"INVITE ")]

    def test_invite_accepts_only_the_password(self):
        c = self.start(b"ADDUSER peer!*@host * INVITE " + SECRET_HASH + b"\n")
        c.op_channel()
        self.assertEqual(self.invited(c, b"wrong"), [])
        self.assertEqual(self.invited(c, b""), [])
        self.assertEqual(self.invited(c, SECRET_HASH), [])
        self.assertEqual(self.invited(c, b"secret"), [b"INVITE peer #chan"])

    def test_invite_with_unusable_stored_field(self):
        for field in UNUSABLE:
            with self.subTest(field=field):
                c = self.start(b"ADDUSER peer!*@host * INVITE " + field + b"\n")
                c.op_channel()
                for password in self.attempts(field):
                    self.assertEqual(self.invited(c, password), [], password)
                self.finish(c)

    # CTCP XLINK: success is a DCC BOT offer on the wire.  The userlist
    # branch of the handler compares the stored field with the text sent
    # and so accepts no password at all; the control uses BOT_PASSWD.
    def linked(self, c, password):
        return [l for l in c.ctcp(b"XLINK peer " + password) if b"\x01DCC BOT " in l]

    def test_xlink_offer_is_visible(self):
        c = self.start(b"")
        c.command("/set BOT_PASSWD linkpass")
        c.sync()
        self.assertEqual(self.linked(c, b"wrong"), [])
        self.assertEqual(len(self.linked(c, b"linkpass")), 1)

    def test_xlink_with_unusable_stored_field(self):
        for field in UNUSABLE + (SECRET_HASH,):
            with self.subTest(field=field):
                c = self.start(b"ADDUSER peer!*@host * BOT,DCC " + field + b"\n")
                for password in self.attempts(field):
                    if password:
                        self.assertEqual(self.linked(c, password), [], password)
                self.finish(c)

    # CTCP IDENT looks the sender up under the host "*", which only an
    # entry whose host mask is "*" matches.  Success is the notice that
    # the entry's host was updated.
    def identified(self, c, password):
        return [l for l in c.ctcp(b"IDENT peer " + password)
                if l.startswith(b"NOTICE peer :UserHost updated")]

    def test_ident_accepts_only_the_password(self):
        c = self.start(b"ADDUSER @peer!* * INVITE " + SECRET_HASH + b"\n")
        self.assertEqual(self.identified(c, b"wrong"), [])
        self.assertEqual(self.identified(c, SECRET_HASH), [])
        self.assertEqual(len(self.identified(c, b"secret")), 1)

    def test_ident_with_unusable_stored_field(self):
        for field in UNUSABLE:
            with self.subTest(field=field):
                c = self.start(b"ADDUSER @peer!* * INVITE " + field + b"\n")
                for password in self.attempts(field):
                    if password:
                        self.assertEqual(self.identified(c, password), [], password)
                self.finish(c)


if __name__ == "__main__":
    unittest.main(verbosity=2)
