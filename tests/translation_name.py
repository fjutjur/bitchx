#!/usr/bin/env python3
"""/SET TRANSLATION takes the name of a file in the table directory.

Usage: python3 tests/translation_name.py /absolute/path/to/BitchX
Loopback server only.  The name was appended to the compiled-in table
directory as given, so "../NAME" made the client look for, open and load
a table outside it.  A name with a "/" or "\\", and "." and "..", must
now be refused with a message, before anything is opened, whether it is
typed or comes from a loaded settings file.  A failed load must leave
the active table's name in the setting, or clear it if none is active.
LATIN_1 selects transparent mode and is the startup default.  Shipped
tables must load by name in any case.  The old default LATIN1 caused
a file lookup at startup and cleared the setting if the file was
missing.  A table named LATIN1 must no longer load at startup.  A
settings file with "SET TRANSLATION LATIN_1", "SET -TRANSLATION" or no
such line, as /SAVEIRC writes them, must load over the default without
an error.  That a readable table outside the directory is not opened
is checked by translation_table.c, which can place one there; this test
cannot write next to the compiled-in directory.

The shipped table is read from the compiled-in TRANSLATION_PATH, taken
from source/Makefile in the build tree (BX_BUILD_DIR, else the tree the
client lies in).  Its two cases are skipped only where no CP437 file,
plain or compressed, is there; where one is, the client must load it.
Nothing is written there: malformed tables are left to
translation_table.c, which has a directory of its own.
"""
import os
from pathlib import Path
import re
import unittest
from unittest import mock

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


def cp437_installed():
    """Whether the client can load CP437; report a skip where it cannot."""
    directory = translation_path()
    if any((directory / ("CP437" + suffix)).is_file()
           for suffix in ("", ".gz", ".Z", ".z", ".bz2")):
        return True
    report("SKIP", f"translation table CP437 is not installed in {directory}")
    return False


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

    def run_set(self, command, variable="TRANSLATION"):
        """Run a command; return what it printed and the setting after it."""
        c = self.client
        self.step += 1
        tag = f"translation-{self.step}"
        start = len(c.output)
        c.command(command)
        c.command(f"/eval echo $toupper({tag}) [${variable}]")
        c.wait_output(tag)
        printed, _, rest = bytes(c.output[start:]).partition(tag.upper().encode() + b" ")
        return printed, rest.split(b"\n")[0].strip()

    def refused(self, command, name, kept=b""):
        printed, value = self.run_set(command)
        self.assertIn(INVALID + b' "' + name + b'" !', printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[" + kept + b"]")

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

    def test_default_is_transparent_mode(self):
        # The default was set as LATIN1, a name looked up as a table file;
        # where none is installed, every start cleared the setting.  A
        # failed lookup at startup clears it, so the value is the
        # evidence that none was made.  What initialisation prints is not
        # displayed, so the absence of a message below shows little.
        c = self.client
        printed, value = self.run_set("/set TRANSLATION")
        self.assertEqual(value, b"[LATIN_1]")
        shown = re.sub(rb"\x1b\[[0-9;]*m", b"", printed)
        self.assertIn(b"TRANSLATION LATIN_1", shown, printed)
        self.assertNotIn(b"has no value", shown, printed)
        self.assertNotIn(CANNOT, c.output)
        self.assertNotIn(INVALID, c.output)

    def load_saved(self, line):
        """/LOAD a settings file over the default, as at startup.

        The file ends with a change of TAB_MAX from its default of 8; its
        value after the load shows that the file was read to the end.
        """
        c = self.client
        _, value = self.run_set("/eval echo default")
        self.assertEqual(value, b"[LATIN_1]")
        _, value = self.run_set("/eval echo default", "TAB_MAX")
        self.assertEqual(value, b"[8]")
        # /SAVEIRC -SET writes "SET TRANSLATION <name>" for a changed
        # setting and "SET -TRANSLATION" for an emptied one; /LOAD hides
        # what the lines print, a change of DISPLAY shows it again.
        (c.path / "saved").write_bytes(b"SET DISPLAY OFF\nSET DISPLAY ON\n"
                                       + line + b"\nSET TAB_MAX 7\n")
        printed, value = self.run_set(f"/load {c.path / 'saved'}")
        _, tab_max = self.run_set("/eval echo loaded", "TAB_MAX")
        self.assertEqual(tab_max, b"[7]", printed)
        return printed, value

    def test_saved_transparent_mode_loads(self):
        printed, value = self.load_saved(b"SET TRANSLATION LATIN_1")
        self.assertIn(b"Value of TRANSLATION set to LATIN_1", printed, printed)
        self.assertNotIn(INVALID, printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[LATIN_1]")

    def test_saved_empty_setting_loads(self):
        printed, value = self.load_saved(b"SET -TRANSLATION")
        self.assertNotIn(INVALID, printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[]")

    def test_saved_file_without_setting_keeps_default(self):
        # $TRANSLATION was empty here before LATIN_1 became the default.
        printed, value = self.load_saved(b"SET HOLD_MODE OFF")
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[LATIN_1]")

    def test_saved_latin1_is_a_table_name(self):
        # Only the old built-in default used this name.  On an
        # installation without a table named LATIN1 no save writes it,
        # since loading it fails and empties the setting.  It is still
        # the name of a table file, which is not there.
        directory = translation_path()
        if any((directory / ("LATIN1" + suffix)).exists()
               for suffix in ("", ".gz", ".Z", ".z", ".bz2")):
            report("SKIP", f"a table named LATIN1 is installed in {directory}")
            return
        printed, value = self.load_saved(b"SET TRANSLATION LATIN1")
        self.assertIn(CANNOT + b' "LATIN1" !', printed, printed)
        self.assertEqual(value, b"[]")

    def test_shipped_table_loads(self):
        if not cp437_installed():
            return
        printed, value = self.run_set("/set TRANSLATION cp437")
        self.assertNotIn(INVALID, printed, printed)
        self.assertNotIn(CANNOT, printed, printed)
        self.assertEqual(value, b"[CP437]")
        # It stays in use, and in the setting, when another cannot be loaded.
        self.refused("/set TRANSLATION ../x", b"../X", b"CP437")
        printed, value = self.run_set("/set TRANSLATION nosuch")
        self.assertIn(CANNOT + b' "NOSUCH" !', printed, printed)
        self.assertEqual(value, b"[CP437]")
        _, value = self.run_set("/set -TRANSLATION")
        self.assertEqual(value, b"[]")


class TranslationState(network_regression.ClientTest):
    """What the client translates and saves, not only what the setting says."""
    # Dumb mode bypasses both translation tables.
    terminal = True

    def setUp(self):
        # In a UTF-8 locale a lone byte from 0x80 up is not shown as itself.
        with mock.patch.object(network_regression, "utf8_locale", return_value="C"):
            super().setUp()

    def check_state(self, command, name, translated, error=None):
        """Run a command, then check $TRANSLATION, /SAVEIRC and both tables.

        CP437 has n-tilde at 0xa4, Latin-1 at 0xf1.  With the table in use
        a typed 0xa4 becomes 0xf1 (241), and 0xf1 is displayed as 0xa4.
        """
        c = self.client
        start = len(c.output)
        c.command(command)
        os.write(c.master, b"/eval echo $toupper(probe) [$TRANSLATION] "
                           b"$ascii(\xa4) $chr(241) end\r")
        c.command("/saveirc -set -file saved")
        c.wait_output("saved")
        printed = bytes(c.output[start:])
        if error:
            self.assertIn(error, printed)
        probe = b"241 \xa4" if translated else b"164 \xf1"
        self.assertEqual(printed.partition(b"PROBE ")[2].partition(b" end")[0],
                         b"[" + name.encode() + b"] " + probe, printed)
        setting = f"SET TRANSLATION {name}" if name else "SET -TRANSLATION"
        saved = c.path / "saved"
        lines = [line for line in saved.read_bytes().splitlines()
                 if re.match(rb"SET -?TRANSLATION\b", line)]
        self.assertEqual(lines, [setting.encode()])
        saved.unlink()

    def check_failures(self, name, translated):
        self.check_state("/set TRANSLATION ../x", name, translated, INVALID)
        self.check_state("/set TRANSLATION nosuch", name, translated, CANNOT)

    def test_failed_load_keeps_active_table(self):
        if not cp437_installed():
            return
        # No table in use: at startup (LATIN_1), and with the setting empty.
        self.check_failures("", False)
        self.check_state("/set -TRANSLATION", "", False)
        self.check_failures("", False)

        self.check_state("/set TRANSLATION cp437", "CP437", True)
        self.check_failures("CP437", True)

        # A table that was turned off must not be named again.
        self.check_state("/set TRANSLATION latin_1", "LATIN_1", False)
        self.check_failures("", False)
        self.check_state("/set TRANSLATION cp437", "CP437", True)
        self.check_state("/set -TRANSLATION", "", False)
        self.check_failures("", False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
