#!/usr/bin/env python3
"""/SET TRANSLATION takes the name of a file in the table directory.

Usage: python3 tests/translation_name.py /absolute/path/to/BitchX
Loopback server only.  The name was appended to the compiled-in table
directory as given, so "../NAME" made the client look for, open and load
a table outside it.  A name with a "/" or "\\", and "." and "..", must
now be refused with a message, before anything is opened, whether it is
typed or comes from a loaded settings file, and the setting is then
empty, as after any table that cannot be loaded.  LATIN_1 (no table)
must still be accepted, and a shipped table must still load by its name,
in any case.  That a readable table outside the directory is not opened
is checked by translation_table.c, which can place one there; this test
cannot write next to the compiled-in directory.

The shipped table is read from the compiled-in TRANSLATION_PATH, taken
from source/Makefile in the build tree (BX_BUILD_DIR, else the tree the
client lies in).  That case is skipped only where no CP437 file, plain
or compressed, is there; where one is, the client must load it.
"""
import os
from pathlib import Path
import re
import unittest

from compat import report
import network_regression
from network_regression import Client  # consumes the binary path

INVALID = b"Invalid translation table name"
CANNOT = b"Cannot open character table definition"


def translation_path():
    """TRANSLATION_PATH as source/Makefile in the build tree defines it."""
    build = os.environ.get("BX_BUILD_DIR") or Path(network_regression.BINARY).parent.parent
    names = {}
    for line in (Path(build) / "source" / "Makefile").read_text().splitlines():
        match = re.match(r"([A-Za-z_]+)\s*=\s*(.*)$", line)
        if match:
            names.setdefault(match.group(1), match.group(2).strip())
    value = names["TRANSLATION_PATH"]
    reference = re.compile(r"\$[({]([A-Za-z_]+)[)}]")
    for _ in range(20):
        value, count = reference.subn(lambda m: names.get(m.group(1), ""), value)
        if not count:
            return Path(value)
    raise AssertionError("TRANSLATION_PATH does not expand: " + value)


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
                     b"TABLES/CP437", b"/CP437", b"CP437/", b"..", b".",
                     b"..\\CP437", b"..\\..\\DECOY", b"\\CP437"):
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

    def test_transparent_mode_is_accepted(self):
        # LATIN_1 names no file and needs no installed table.
        printed, value = self.run_set("/set TRANSLATION latin_1")
        self.assertNotIn(INVALID, printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[LATIN_1]")

    def test_shipped_table_loads(self):
        directory = translation_path()
        if not any((directory / ("CP437" + suffix)).is_file()
                   for suffix in ("", ".gz", ".Z", ".z", ".bz2")):
            report("SKIP", f"translation table CP437 is not installed in {directory}")
            return
        printed, value = self.run_set("/set TRANSLATION cp437")
        self.assertNotIn(INVALID, printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[CP437]")


if __name__ == "__main__":
    unittest.main(verbosity=2)
