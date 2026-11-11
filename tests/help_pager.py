#!/usr/bin/env python3
"""/EHELP shows a whole help file, with HELP_PAGER on or off.

Usage: python3 tests/help_pager.py /absolute/path/to/BitchX
The help files are temporary ones under the fixture's IRCLIB.
"""
import unittest

from network_regression import Client  # consumes the binary path

LINES = 120


class HelpPagerTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        # HELP_PATH defaults to $IRCLIB/help.
        topics = self.client.path / "help"
        topics.mkdir()
        (topics / "pagertest").write_text(
            "".join(f"pagertest line {n:03d} of {LINES}\n" for n in range(1, LINES + 1))
            + "! a comment line is not shown\n")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def show(self, pager):
        c = self.client
        c.command(f"/set HELP_PAGER {pager}")
        c.command("/ehelp pagertest")
        c.barrier(f"help-shown-{pager.lower()}")
        self.assertIn(b"*** Help on pagertest", c.output)
        for n in range(1, LINES + 1):
            line = f"pagertest line {n:03d} of {LINES}".encode()
            self.assertEqual(c.output.count(line), 1, line)
        self.assertNotIn(b"a comment line", c.output)

    def test_pager_off_shows_the_file(self):
        self.show("OFF")

    def test_pager_on_shows_the_file(self):
        self.show("ON")

    def test_pager_off_twice(self):
        c = self.client
        c.command("/set HELP_PAGER OFF")
        for n in (1, 2):
            c.command("/ehelp pagertest")
            c.barrier(f"help-shown-{n}")
            self.assertEqual(c.output.count(b"pagertest line 120 of 120"), n)
        c.command("/ehelp nosuchtopic")
        c.barrier("no-topic")
        self.assertIn(b"No help available on nosuchtopic", c.output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
