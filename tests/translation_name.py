#!/usr/bin/env python3
"""/SET TRANSLATION takes the name of a file in the table directory.

Usage: python3 tests/translation_name.py /absolute/path/to/BitchX
Loopback server only.  The name was appended to the compiled-in table
directory as given, so "../NAME" made the client look for, open and load
a table outside it.  A name with a "/", or "." or "..", must now be
refused with a message, before anything is opened, whether it is typed or
comes from a loaded settings file, and the setting is then empty, as
after any table that cannot be loaded.  A shipped table must still load
by its name, in any case.  That a readable table outside the directory
is not opened is checked by translation_table.c, which can place one
there; this test cannot write next to the compiled-in directory.  The
shipped table is read from the install path, and that part is skipped
where it is not installed.
"""
import unittest

from compat import report
from network_regression import Client  # consumes the binary path

INVALID = b"Invalid translation table name"
CANNOT = b"Cannot open character table definition"


class TranslationName(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.step = 0

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def run_set(self, command):
        """Run a command; return what it printed and the setting after it."""
        c = self.client
        self.step += 1
        tag = f"translation-{self.step}"
        start = len(c.output)
        c.command(command)
        c.command(f"/eval echo $toupper({tag}) [$TRANSLATION]")
        c.wait_output(tag)
        printed, _, rest = bytes(c.output[start:]).partition(tag.upper().encode() + b" ")
        return printed, rest.split(b"\n")[0].strip()

    def refused(self, command, name):
        printed, value = self.run_set(command)
        self.assertIn(INVALID + b' "' + name + b'" !', printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[]")

    def test_names_outside_the_directory_are_refused(self):
        for name in (b"../CP437", b"../../../../../../ETC/PASSWD",
                     b"TABLES/CP437", b"/CP437", b"CP437/", b"..", b"."):
            self.refused("/set TRANSLATION " + name.decode(), name)
        # Lower case is folded before the check, as before the lookup.
        self.refused("/set TRANSLATION ../cp437", b"../CP437")

    def test_loaded_setting_is_checked(self):
        # A settings file sets variables with the same SET command.  /LOAD
        # hides what the lines print; a change of DISPLAY shows it again.
        c = self.client
        (c.path / "settings").write_bytes(b"SET DISPLAY OFF\nSET DISPLAY ON\n"
                                          b"SET TRANSLATION ../CP437\n")
        self.refused(f"/load {c.path / 'settings'}", b"../CP437")

    def test_shipped_table_loads(self):
        printed, value = self.run_set("/set TRANSLATION cp437")
        if CANNOT in printed:
            report("SKIP", "translation table CP437 is not installed at the "
                   "client's compiled-in path")
            return
        self.assertNotIn(INVALID, printed, printed)
        self.assertEqual(value, b"[CP437]")
        # Transparent mode is not a file and is unaffected.
        printed, value = self.run_set("/set TRANSLATION latin_1")
        self.assertNotIn(INVALID, printed, printed)
        self.assertEqual(value, b"[LATIN_1]")


if __name__ == "__main__":
    unittest.main(verbosity=2)
