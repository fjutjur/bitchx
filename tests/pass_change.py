#!/usr/bin/env python3
"""Changing a userlist password with "/msg <client> PASS old new".

Usage: python3 tests/pass_change.py /absolute/path/to/BitchX
Loopback server only.  The sender is whoever matches the entry's
user@host; knowing the stored password is what the old word proves.
Whether a password is accepted is observed with CTCP INVITE, which sends
an INVITE for the sender only when the entry's password was given.
"""
import unittest

from checkpass_ctcp import SECRET_HASH, SavedClient  # consumes argv[1]


class PassChange(unittest.TestCase):
    def start(self, field):
        entry = b"ADDUSER peer!*@host * INVITE" + (b" " + field if field else b"")
        c = SavedClient(entry + b"\n")
        self.addCleanup(self.finish, c)
        c.op_channel()
        return c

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
    def msg(c, text):
        c.sent_after(b":peer!user@host PRIVMSG bxreview :" + text + b"\r\n")

    @staticmethod
    def accepts(c, password):
        text = b"INVITE #chan" + (b" " + password if password else b"")
        return [l for l in c.ctcp(text) if l.startswith(b"INVITE ")] == \
            [b"INVITE peer #chan"]

    @staticmethod
    def stored(c):
        """The entry's password field in the save file, which every
        accepted change rewrites."""
        c.sync()
        for line in (c.path / ".BitchX" / "BitchX.sav").read_bytes().split(b"\n"):
            words = line.split()
            if words[:2] == [b"ADDUSER", b"peer!*@host"]:
                return words[4] if len(words) > 4 else b""
        raise AssertionError("entry is gone from the save file")

    def test_wrong_old_password_changes_nothing(self):
        c = self.start(SECRET_HASH)
        for attempt in (b"PASS wrong attacker", b"PASS attacker attacker",
                        b"PASS attacker", b"PASS " + SECRET_HASH + b" attacker",
                        b"PASS * attacker"):
            self.msg(c, attempt)
            self.assertEqual(self.stored(c), SECRET_HASH, attempt)
        for password in (b"wrong", b"attacker", b"*", SECRET_HASH):
            self.assertFalse(self.accepts(c, password), password)
        self.assertTrue(self.accepts(c, b"secret"))

    def test_correct_old_password_changes_it(self):
        c = self.start(SECRET_HASH)
        self.assertTrue(self.accepts(c, b"secret"))
        self.msg(c, b"PASS secret renewed")
        self.assertNotIn(self.stored(c), (SECRET_HASH, b"", b"renewed"))
        self.assertFalse(self.accepts(c, b"secret"))
        self.assertTrue(self.accepts(c, b"renewed"))

    def test_first_password_can_be_set(self):
        c = self.start(b"")
        self.assertEqual(self.stored(c), b"")
        self.msg(c, b"PASS first")
        self.assertNotIn(self.stored(c), (b"", b"first"))
        self.assertTrue(self.accepts(c, b"first"))
        self.assertFalse(self.accepts(c, b"other"))
        # Once set it is a stored password like any other.
        self.msg(c, b"PASS other other")
        self.assertTrue(self.accepts(c, b"first"))
        self.assertFalse(self.accepts(c, b"other"))

    def test_locked_or_malformed_field_is_not_replaced(self):
        # "*" is what is stored when no hash could be made; the others
        # are fields crypt() cannot check.  None can be the old password.
        for field in (b"*", b"x", b"!!notahash", b"*0"):
            with self.subTest(field=field):
                c = self.start(field)
                for attempt in (b"PASS " + field + b" attacker",
                                b"PASS attacker attacker", b"PASS attacker",
                                b"PASS * attacker"):
                    self.msg(c, attempt)
                    self.assertEqual(self.stored(c), field, attempt)
                for password in (b"attacker", field, b"*"):
                    self.assertFalse(self.accepts(c, password), password)
                self.finish(c)


if __name__ == "__main__":
    unittest.main(verbosity=2)
