#!/usr/bin/env python3
"""Userlist passwords after /RELOAD.

Usage: python3 tests/reload_passwords.py /absolute/path/to/BitchX
Loopback server only.  The save file holds password hashes.  Read at
startup they are stored as written; /RELOAD reads the same file and must
store them the same way, not hash them again.  Hashed again, the
password became the old hash, and a locked entry ("*", or a field crypt()
cannot use as a salt) became one whose password is that text.  Whether a
password is accepted is observed with CTCP INVITE, as in pass_change.py.
"""
import unittest

from checkpass_ctcp import SECRET_HASH, SavedClient  # consumes argv[1]


class ReloadPasswords(unittest.TestCase):
    def start(self, field):
        c = SavedClient(b"ADDUSER peer!*@host * INVITE " + field + b"\n")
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
    def accepts(c, password):
        return [l for l in c.ctcp(b"INVITE #chan " + password)
                if l.startswith(b"INVITE ")] == [b"INVITE peer #chan"]

    @staticmethod
    def reload(c, times=1):
        for _ in range(times):
            c.command("/reload")
        c.sync()

    def test_password_survives_reload(self):
        c = self.start(SECRET_HASH)
        self.assertTrue(self.accepts(c, b"secret"))
        self.reload(c, 2)
        self.assertTrue(self.accepts(c, b"secret"))
        self.assertFalse(self.accepts(c, SECRET_HASH))
        # Saved and read back once more, it is still the same hash.
        c.command("/save")
        c.sync()
        saved = (c.path / ".BitchX" / "BitchX.sav").read_bytes()
        self.assertIn(b"ADDUSER peer!*@host * INVITE " + SECRET_HASH + b"\n", saved)
        self.reload(c)
        self.assertTrue(self.accepts(c, b"secret"))

    def test_locked_entry_stays_locked(self):
        for field in (b"*", b"x", b"!!notahash"):
            with self.subTest(field=field):
                c = self.start(field)
                self.reload(c)
                for password in (field, b"*", b"secret"):
                    self.assertFalse(self.accepts(c, password), password)
                self.finish(c)


if __name__ == "__main__":
    unittest.main(verbosity=2)
