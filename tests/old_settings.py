#!/usr/bin/env python3
"""Settings files written before the CD player was removed still load.

Usage: python3 tests/old_settings.py /absolute/path/to/BitchX
Loopback server only.  /SAVE used to write every BitchX variable, so an
old settings file holds "SET CD_DEVICE <device>" or "SET -CD_DEVICE".
Both must load without a complaint and leave the lines after them in
force.  Neither /SAVE nor /SAVEIRC may write the variable again.
"""
import unittest

from network_regression import Client  # consumes the binary path


class OldSettings(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def values(self, marker):
        """CD_DEVICE and the two settings that follow it in the file."""
        c = self.client
        start = len(c.output)
        c.command(f"/eval echo $toupper({marker}) [$CD_DEVICE] $CTCP_DELAY $TAB_MAX")
        c.wait_output(marker)
        _, _, rest = bytes(c.output[start:]).partition(marker.upper().encode() + b" ")
        return rest.split(b"\n")[0].strip()

    def check(self, line, value):
        c = self.client
        # Start from another value, so that the line has something to change.
        c.command("/set CD_DEVICE before")
        c.command("/set CTCP_DELAY 11")
        c.command("/set TAB_MAX 6")
        self.assertEqual(self.values("before-load"), b"[before] 11 6")
        # /LOAD hides what the lines print; a change of DISPLAY shows it.
        old = c.path / "old"
        old.write_bytes(b"SET DISPLAY OFF\nSET DISPLAY ON\n" + line
                        + b"\nSET CTCP_DELAY 17\nSET TAB_MAX 7\n")
        start = len(c.output)
        c.command(f"/load {old}")
        self.assertEqual(self.values("after-load"), b"[" + value + b"] 17 7")
        printed = bytes(c.output[start:])
        # The later line shows that messages of the load are seen at all.
        self.assertIn(b"Value of TAB_MAX set to 7", printed)
        self.assertNotIn(b"No such variable", printed)
        self.assertNotIn(b"is ambiguous", printed)

        # -GLOBAL includes what a loaded file has set.
        saveirc = c.path / "saveirc"
        c.command(f"/saveirc -set -global -file {saveirc}")
        c.command("/save")
        c.wait_output("saved")
        saved = (c.path / ".BitchX" / "BitchX.sav").read_bytes()
        for name, text, control in (("/SAVEIRC", saveirc.read_bytes(), b"SET TAB_MAX 7"),
                                    ("/SAVE", saved, b"SET CTCP_DELAY 17")):
            with self.subTest(command=name):
                self.assertIn(control, text.splitlines())
                self.assertNotIn(b"CD_DEVICE", text)

    def test_device_set(self):
        self.check(b"SET CD_DEVICE /dev/cdrom", b"/dev/cdrom")

    def test_device_unset(self):
        self.check(b"SET -CD_DEVICE", b"")


if __name__ == "__main__":
    unittest.main(verbosity=2)
