#!/usr/bin/env python3
"""Dropping a channel's settings frees its CHANNEL_LOG_LEVEL.

Usage: python3 tests/cset_teardown.py /absolute/path/to/BitchX
Loopback server only.  /DUMP CSETS drops the settings of every joined
channel and makes new ones.  Repeated, with the default level and with a
long one set by /CSET, that must not make the client grow, and must leave
default settings that can be changed again.

The client's resident size tells leaked from freed.  Client(measure_rss)
bounds the freed blocks ASan holds back, and the warm-up fills them, so
the same limit holds for sanitizer builds.
"""
import re
import unittest

from compat import resident_kb
from network_regression import Client  # consumes the binary path

LIMIT_KB = 1024
# What "ALL -CRAP" is stored and shown as.  ALL does not include DEBUG.
LONG_LEVEL = (b"PUBLIC MSGS NOTICES WALLS WALLOPS NOTES OPNOTES SNOTES ACTIONS DCC CTCP "
              b"USERLOG1 USERLOG2 USERLOG3 USERLOG4 USERLOG5 BEEP TCL SEND_MSG KILL "
              b"MODEUSER MODECHAN KICK KICKUSER PARTS INVITES JOIN TOPIC HELP NOTIFY")
SHOW = "cset #c CHANNEL_LOG_LEVEL"
COLOR = re.compile(rb"\x1b\[[0-9;]*m")
SHOWN = re.compile(rb"^ *#c \.*CHANNEL_LOG_LEVEL +(.*?)\r?$", re.M)


class CsetTeardown(unittest.TestCase):
    def setUp(self):
        self.client = Client(measure_rss=True)
        self.addCleanup(self.client.close)
        self.step = 0
        self.client.send(b":bxreview!x@y JOIN #c\r\n")
        self.client.barrier("joined")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def run_command(self, command):
        """Run a command; what the client printed for it."""
        shown = len(self.client.output)
        self.client.command(command)
        self.step += 1
        # Waits for the repeats before it, however slow the build.
        self.client.wait_output(f"cset-{self.step}", timeout=60)
        return bytes(self.client.output[shown:])

    def levels(self, command):
        """Run a command; every whole CHANNEL_LOG_LEVEL value it showed."""
        return SHOWN.findall(COLOR.sub(b"", self.run_command(command)))

    def check_growth(self, command, warm, repeats, shown):
        """Repeat a command.  Every round must show the levels in shown, and
        after the warm-up the client must not grow."""
        pid = self.client.process.pid
        self.check_rounds(command, warm, shown)
        before = resident_kb(pid)
        self.check_rounds(command, repeats, shown)
        growth = resident_kb(pid) - before
        self.assertLess(growth, LIMIT_KB, f"{command} grew RSS by {growth} KiB")

    def check_rounds(self, command, count, shown):
        found = self.levels(f"/repeat {count} {command}")
        self.assertEqual(len(found), count * len(shown))
        # Report the first wrong value, not tens of thousands of them.
        for number, level in enumerate(found):
            if level != shown[number % len(shown)]:
                self.fail(f"{command}: value {number} shown is {level!r}, "
                          f"not {shown[number % len(shown)]!r}")

    def test_default_level_is_freed(self):
        self.assertEqual(self.levels(f"/{SHOW} MSGS"), [b"MSGS"])
        self.run_command("/dump csets")
        self.assertEqual(self.levels(f"/{SHOW}"), [b"ALL"])
        # So many rounds because the string lost in each is only "ALL".
        self.check_growth("dump csets", 20000, 150000, [])
        self.assertEqual(self.levels(f"/{SHOW}"), [b"ALL"])

    def test_long_level_is_freed(self):
        # Each round shows the level as it is set and after the teardown.
        self.client.command(f"/alias relevel {{{SHOW} ALL -CRAP;dump csets;{SHOW}}}")
        # The warm-up fills the lastlog, which keeps 5120 lines by default.
        self.check_growth("relevel", 6000, 20000, [LONG_LEVEL, b"ALL"])
        self.assertEqual(self.levels(f"/{SHOW} MSGS"), [b"MSGS"])
        self.assertEqual(self.levels(f"/{SHOW}"), [b"MSGS"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
