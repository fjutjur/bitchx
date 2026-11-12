#!/usr/bin/env python3
"""Userlist passwords read from the save file, and from other scripts.

Usage: python3 tests/reload_passwords.py /absolute/path/to/BitchX
Loopback server only.  The save file holds each password as stored: a
hash, or a field that matches nothing ("*", or one crypt() cannot use as
a salt).  Read at startup, by /RELOAD or by /LOAD of that file, ADDUSER
must keep the field as it is.  Hashed again, the password became the old
hash, and a locked entry became one whose password is that text.  Any
other ADDUSER, such as one in a script that the save file loads, has a
password typed by a person and must hash it.  Whether a password is
accepted is observed with CTCP INVITE, as in pass_change.py.
"""
import gzip
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import time
import unittest

import network_regression
from checkpass_ctcp import SECRET_HASH, SavedClient  # consumes argv[1]

ENTRY = b"ADDUSER peer!*@host * INVITE "


class FilesClient(SavedClient):
    """SavedClient that also writes files into its HOME first, and may keep
    -q (which leaves the save file unread at startup)."""
    def __init__(self, saved, files=None, quiet=False, gzipped=False):
        real = subprocess.Popen

        def popen(args, **kwargs):
            if gzipped:
                # Only BitchX.sav.gz, which the loader falls back to.
                sav = Path(kwargs["cwd"]) / ".BitchX" / "BitchX.sav"
                sav.with_name("BitchX.sav.gz").write_bytes(gzip.compress(sav.read_bytes()))
                sav.unlink()
            for name, data in (files or {}).items():
                (Path(kwargs["cwd"]) / name).parent.mkdir(exist_ok=True)
                (Path(kwargs["cwd"]) / name).write_bytes(data)
            if quiet:
                # SavedClient's own wrapper drops -q; put it back.
                args = args[:1] + ["-q"] + args[1:]
            return real(args, **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__(saved)
        finally:
            network_regression.subprocess.Popen = real


class SavedPasswords(unittest.TestCase):
    def start(self, saved, files=None, quiet=False, gzipped=False):
        c = FilesClient(saved, files, quiet, gzipped)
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
    def accepts(c, password, sender=b"peer!user@host"):
        nick = sender.split(b"!")[0]
        return [l for l in c.ctcp(b"INVITE #chan " + password, sender)
                if l.startswith(b"INVITE ")] == [b"INVITE " + nick + b" #chan"]

    @staticmethod
    def type(c, *commands):
        for command in commands:
            c.command(command)
        c.sync()

    @staticmethod
    def saved_field(c, nick=b"peer"):
        c.command("/save")
        c.sync()
        for line in (c.path / ".BitchX" / "BitchX.sav").read_bytes().split(b"\n"):
            if line.startswith(b"ADDUSER " + nick + b"!"):
                return line.split()[4]
        raise AssertionError("entry is gone from the save file")

    def test_password_survives_reload(self):
        c = self.start(ENTRY + SECRET_HASH + b"\n")
        self.assertTrue(self.accepts(c, b"secret"))
        self.type(c, "/reload", "/reload")
        self.assertTrue(self.accepts(c, b"secret"))
        self.assertFalse(self.accepts(c, SECRET_HASH))
        # Saved and read back once more, it is still the same hash.
        self.assertEqual(self.saved_field(c), SECRET_HASH)
        self.type(c, "/reload")
        self.assertTrue(self.accepts(c, b"secret"))

    def test_locked_entry_stays_locked(self):
        for field in (b"*", b"x", b"!!notahash"):
            with self.subTest(field=field):
                c = self.start(ENTRY + field + b"\n")
                self.type(c, "/reload")
                for password in (field, b"*", b"secret"):
                    self.assertFalse(self.accepts(c, password), password)
                self.finish(c)

    def test_load_of_the_save_file(self):
        # Started with -q, the save file is read only by /LOAD.
        for field, good in ((SECRET_HASH, b"secret"), (b"*", None)):
            with self.subTest(field=field):
                c = self.start(ENTRY + field + b"\n", quiet=True)
                self.assertFalse(self.accepts(c, b"secret"))
                self.type(c, "/load ~/.BitchX/BitchX.sav")
                if good:
                    self.assertTrue(self.accepts(c, good))
                for password in (field, b"*"):
                    self.assertFalse(self.accepts(c, password), password)
                self.finish(c)

    def test_script_loaded_from_the_save_file_hashes(self):
        script = b"ADDUSER other!*@elsewhere * INVITE typed\n"
        saved = ENTRY + SECRET_HASH + b"\nLOAD ~/users.script\n"
        c = self.start(saved, {"users.script": script})
        other = b"other!user@elsewhere"
        self.assertTrue(self.accepts(c, b"secret"))
        self.assertTrue(self.accepts(c, b"typed", other))
        stored = self.saved_field(c, b"other")
        self.assertNotIn(stored, (b"typed", b"*"))
        # The same on /RELOAD, and for a script loaded by hand.
        self.type(c, "/reload")
        self.assertTrue(self.accepts(c, b"typed", other))
        self.assertTrue(self.accepts(c, b"secret"))
        self.type(c, "/load ~/users.script")
        self.assertTrue(self.accepts(c, b"typed", other))

    def test_save_file_found_through_load_path(self):
        # A relative CTOOLZ_DIR, read from another directory: the loader
        # finds the save file through LOAD_PATH.
        for field, good in ((SECRET_HASH, b"secret"), (b"*", None)):
            with self.subTest(field=field):
                c = self.start(b"", {"state/BitchX.sav": ENTRY + field + b"\n",
                                     "elsewhere/x": b""}, quiet=True)
                self.type(c, "/set CTOOLZ_DIR state", f"/set LOAD_PATH {c.path}",
                          f"/cd {c.path}/elsewhere", "/reload")
                if good:
                    self.assertTrue(self.accepts(c, good))
                for password in (field, b"*"):
                    self.assertFalse(self.accepts(c, password), password)
                self.finish(c)

    def test_compressed_save_file(self):
        for field, good in ((SECRET_HASH, b"secret"), (b"*", None)):
            with self.subTest(field=field):
                c = self.start(ENTRY + field + b"\n", gzipped=True)
                for attempt in range(2):
                    if good:
                        self.assertTrue(self.accepts(c, good))
                    for password in (field, b"*"):
                        self.assertFalse(self.accepts(c, password), password)
                    self.type(c, "/reload")
                self.finish(c)

    def test_hook_while_a_load_ends(self):
        """The loader frees the file's name, then updates the status line;
        a STATUS_UPDATE hook can run ADDUSER there.  That needs a
        full-screen client, which is on a terminal."""
        with tempfile.TemporaryDirectory(prefix="bx-reload-") as home:
            Path(home, ".BitchX").mkdir()
            Path(home, "hook.bx").write_bytes(
                b"on ^status_update * {if (!added) {@added=1;"
                b"adduser peer!*@host * INVITE typed}}\n")
            master, slave = pty.openpty()
            env = {k: v for k, v in os.environ.items() if not k.startswith("IRC")}
            env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm",
                       ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")
            child = subprocess.Popen(
                [network_regression.BINARY, "-N", "-q", "-n", "bxreview", "127.0.0.1:1"],
                cwd=home, env=env, stdin=slave, stdout=slave, stderr=slave,
                start_new_session=True)
            os.close(slave)
            output = bytearray()
            saved = Path(home, ".BitchX", "BitchX.sav")
            try:
                os.write(master, b"/load hook.bx\n/save\n")
                deadline = time.monotonic() + 15
                while not (saved.exists() and b"ADDUSER peer" in saved.read_bytes()):
                    self.assertLess(time.monotonic(), deadline, bytes(output[-2000:]))
                    if select.select([master], [], [], 0.1)[0]:
                        try:
                            output.extend(os.read(master, 65536))
                        except OSError:
                            self.fail(("client exited", bytes(output[-8000:])))
                fields = [line.split()[4] for line in saved.read_bytes().split(b"\n")
                          if line.startswith(b"ADDUSER peer")]
                # A typed password is stored hashed.
                self.assertEqual(len(fields), 1, fields)
                self.assertNotIn(fields[0], (b"typed", b"*"))
            finally:
                if child.poll() is None:
                    os.write(master, b"/quit\n")
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                os.close(master)
            self.assertNotIn(b"AddressSanitizer", bytes(output))
            self.assertEqual(child.returncode, 0, bytes(output[-2000:]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
