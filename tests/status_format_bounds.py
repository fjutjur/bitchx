#!/usr/bin/env python3
"""A status format that ends inside a % sequence is read no further.

Usage: python3 tests/status_format_bounds.py /absolute/path/to/BitchX
Full-screen client on a PTY, without a server, so that status bars are
built and drawn.  A window has its own copy of the formats: /SET with
/REINITSTAT makes a new one, where a sanitizer build stops at the first
byte read past the end.  /WSET of a short format over a longer one uses
the memory again, so in any build text read past the end shows up.
"""
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

binary = str(Path(sys.argv.pop(1)).resolve())
# Terminal sequences: colours and attributes, and where a line wraps.
SEQUENCES = re.compile(r"\x1b(?:\[[0-9;]*[A-Za-z]|\(B)")
# Endings and what is shown of them.  First those with no key after the %,
# in each form the parser knows; the number of an unclosed map is text.
# Then complete ones: %-, %1 with a literal digit, %>.
UNFINISHED = (("%", ""), ("%<", ""), ("%<5", ""), ("%<5>", ""),
              ("%{", ""), ("%{1", "1"), ("%{1}", ""))
COMPLETE = (("%-", ""), ("%10", "0"), ("%12", "2"), ("%>", ""))
STALE = "STALETEXT"


class StatusFormatBounds(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bx-status-")
        self.addCleanup(temp.cleanup)
        home = temp.name
        self.output = bytearray()
        self.count = 0
        self.master, slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("DISPLAY", "STY")}
        env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm", LC_ALL="C")
        self.child = subprocess.Popen(
            [binary, "-A", "-N", "-q", "-n", "bxreview", "127.0.0.1:1"],
            cwd=home, env=env, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True)
        os.close(slave)
        self.addCleanup(self.stop)
        for line in ("/set REVERSE_STATUS OFF", "/set FULL_STATUS_LINE OFF",
                     "/set STATUS_NO_REPEAT ON", "/set STATUS_DOES_EXPANDOS OFF",
                     "/window double on"):
            self.type(line)
        self.evaluate("ready")

    def stop(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()

    def tearDown(self):
        if self.child.poll() is None:
            self.type("/quit")
            self.read_until(lambda: self.child.poll() is not None)
        self.assertEqual(self.child.returncode, 0, self.tail())
        self.assertNotIn(b"runtime error:", self.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", self.output)

    def tail(self):
        """The sanitizer's report if there is one, else the last output."""
        start = self.output.find(b"ERROR: AddressSanitizer")
        text = self.output[start:start + 1500] if start >= 0 else self.output[-1500:]
        return text.decode("latin-1")

    def read_until(self, done, timeout=20):
        deadline = time.monotonic() + timeout
        while not done():
            if time.monotonic() > deadline:
                self.fail("timed out: " + self.tail())
            if not select.select([self.master], [], [], 0.1)[0]:
                continue
            try:
                self.output.extend(os.read(self.master, 65536))
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                self.child.wait(timeout=10)
                if not done():
                    self.fail("client exited: " + self.tail())

    def type(self, line):
        os.write(self.master, line.encode() + b"\n")

    def evaluate(self, text):
        """What the client prints for text, between two markers that are
        upper-cased by the client and so never seen in the typed line."""
        self.count += 1
        begin, end = f"bxa{self.count}x", f"bxz{self.count}x"
        self.type(f"/eval echo $toupper({begin}){text}$toupper({end})")
        begin, end = begin.upper().encode(), end.upper().encode()
        self.read_until(lambda: end in self.output)
        return self.output.split(begin)[-1].split(end)[0].decode("latin-1")

    def printable(self, text):
        text = SEQUENCES.sub("", self.evaluate(text))
        return "".join(c for c in text if " " <= c <= "~")

    def set_fresh(self, name, value):
        self.type(f"/set {name} {value}")
        self.type("/reinitstat")

    def set_reused(self, name, value):
        self.type(f"/wset 1 {name} {'x' * len(value)}x{STALE}")
        self.type(f"/wset 1 {name} {value}")

    def check_shown(self, text, expected):
        # %> fills the line with spaces, and the terminal output then wraps.
        self.assertNotIn(STALE, text)
        self.assertEqual(text.split()[0], expected)

    def check_format(self, name, line):
        for number, (ending, shown) in enumerate(UNFINISHED + COMPLETE):
            with self.subTest(variable=name, ending=ending):
                prefix = f"PRE{number}FIX"
                for change in (self.set_fresh, self.set_reused):
                    change(name, prefix + ending)
                    if line is None:
                        self.evaluate("parsed")
                        continue
                    status = self.printable(f"$status(1 {line})")
                    self.check_shown(status, prefix + shown)

    # STATUS_FORMAT1 is the first status bar and STATUS_FORMAT2 the second.
    # STATUS_FORMAT itself is not drawn; STATUS_FORMAT3 is parsed always.
    def test_format(self):
        self.check_format("STATUS_FORMAT", None)

    def test_format1(self):
        self.check_format("STATUS_FORMAT1", 0)

    def test_format2(self):
        self.check_format("STATUS_FORMAT2", 1)

    def test_format3(self):
        self.check_format("STATUS_FORMAT3", None)

    def test_components(self):
        # %T is shown without a server; the others are converted all the same.
        self.type("/set STATUS_FORMAT1 [%T%#%-%+%S]")
        for name in ("STATUS_CLOCK", "STATUS_UMODE", "STATUS_TOPIC",
                     "STATUS_MODE", "STATUS_SERVER"):
            for ending, _ in UNFINISHED + COMPLETE:
                with self.subTest(variable=name, ending=ending):
                    text = f"PREFIX{ending}"
                    for change in (self.set_fresh, self.set_reused):
                        change(name, text)
                        status = self.printable("$status(1 0)")
                        self.assertNotIn(STALE, status)
                        if name == "STATUS_CLOCK":
                            self.assertIn("[PREFIX", status)

    def test_statsparse(self):
        # Its argument has a spare zero byte at the end, so only the result
        # is checked here.  It has no %<width>: a % and < alone are dropped.
        for ending, shown in (("%", ""), ("%<", ""), ("%{", ""), ("%{1", "1"),
                              ("%{1}", "")) + COMPLETE:
            with self.subTest(ending=ending):
                self.type(f"/assign bxform PREFIX{ending}")
                self.check_shown(self.printable("$statsparse($bxform)"),
                                 "PREFIX" + shown)


if __name__ == "__main__":
    unittest.main()
