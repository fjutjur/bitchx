#!/usr/bin/env python3
"""The width in a status format, %<width>N, may be longer than its buffer.

Usage: python3 tests/status_width.py /absolute/path/to/BitchX
Full-screen client on a PTY, without a server, so that status bars are
built and drawn.  The digits and dots between %< and > are copied to a
buffer on the stack; the formats here hold more than fit.  The client must
go on, still show the value, and show nothing of the width itself.
Ordinary widths must pad and cut the value as before.
A component such as STATUS_NICK is made into a format for snprintf(), in a
buffer of the same size.  Long text in it leaves no room for the conversion
that follows, which must then be left out whole.  ASan's snprintf() check
runs past the end of a format that ends in % and zeros, so those widths
can make it stop; it does not notice one that ends in a bare %.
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
# Terminal sequences: colours and attributes.
SEQUENCES = re.compile(r"\x1b(?:\[[0-9;]*[A-Za-z]|\(B)")
# BIG_BUFFER_SIZE is 2048.  Lengths around it, then far past it.
# $repeat() gives at most that many, so longer ones are made of several.
LENGTHS = (100, 2044, 2045, 2046, 2047, 2048, 2049, 2050, 3000, 9000)
# Lengths of text that leave from ten bytes to none for what follows.
PREFIXES = range(2038, 2050)


def repeat(length, char):
    """Script text that gives char length times."""
    parts = [1000] * (length // 1000) + [length % 1000]
    return "".join(f"$repeat({n} {char})" for n in parts if n)


class StatusWidth(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bx-width-")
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
                     "/set STATUS_DOES_EXPANDOS OFF", "/set STATUS_NICK %N"):
            self.type(line)
        # Without a server the nickname is a fixed text.
        value = self.shown("[%N]")
        self.assertRegex(value, r"^\[.{8,}\]$")
        self.value = value[1:-1]

    def stop(self):
        if self.child.poll() is None:
            self.child.kill()
        self.child.wait()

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
        text = self.output.split(begin)[-1].split(end)[0].decode("latin-1")
        text = SEQUENCES.sub("", text)
        return "".join(c for c in text if " " <= c <= "~")

    def shown(self, form):
        """The first status bar with this format, given as script text."""
        self.type(f"/eval set STATUS_FORMAT1 {form}")
        self.type("/reinitstat")
        return self.evaluate("$status(1 0)").rstrip(" ")

    def quit(self):
        self.type("/quit")
        self.read_until(lambda: self.child.poll() is not None)
        self.assertEqual(self.child.returncode, 0, self.tail())
        self.assertNotIn(b"runtime error:", self.output)

    def test_ordinary_widths(self):
        value = self.value
        for width, text in (("", value), ("40", value.rjust(40)),
                            (".3", value[:3]), ("6.3", value[:3].rjust(6))):
            with self.subTest(width=width):
                self.assertEqual(self.shown(f"[%<{width}>N]"), f"[{text}]")
        self.quit()

    def test_long_widths(self):
        for length in LENGTHS:
            with self.subTest(length=length):
                self.assertEqual(self.evaluate(f"$strlen({repeat(length, 0)})"),
                                 str(length))
                self.assertEqual(self.shown(f"[%<{repeat(length, 0)}>N]"),
                                 f"[{self.value}]")
        self.quit()

    def test_long_dots(self):
        # Not a width printf() knows, so only what follows it is checked.
        for length in LENGTHS:
            with self.subTest(length=length):
                text = self.shown(f"[%<{repeat(length, '.')}>N]END")
                self.assertTrue(text.startswith("["), text)
                self.assertTrue(text.endswith("]END"), text)
        self.quit()

    def check_component(self, ending, widths=("",)):
        """STATUS_NICK of text and this ending, for each width of %N."""
        for length in PREFIXES:
            self.type(f"/eval set STATUS_NICK {repeat(length, 'x')}{ending}")
            self.assertEqual(self.evaluate("$strlen($STATUS_NICK)"),
                             str(length + len(ending)))
            for width in widths:
                with self.subTest(ending=ending, length=length, width=width):
                    # The value is cut long before the end of the text.
                    self.assertRegex(self.shown(f"[%{width}N]END"),
                                     r"^\[x{40,}\]END$")
        # Room again: nothing is left of the above.
        self.type("/set STATUS_NICK <%N>")
        self.assertEqual(self.shown("[%N]END"), f"[<{self.value}>]END")
        self.quit()
        self.assertNotIn(b"unexpected format specifier", self.output)

    def test_component_value(self):
        self.check_component("%N", ("", "<00>", "<5>", "<12.10>"))

    def test_component_value_long_width(self):
        self.check_component("%N", (f"<{repeat(2045, 0)}>",))

    def test_component_own_width(self):
        self.check_component("%<12.10>N", ("", "<5>"))

    def test_component_own_zeros(self):
        self.check_component("%<00>N")

    def test_component_percent(self):
        # %% and %-: neither is the value, so each % is shown as text.
        self.check_component("%%-")

    def test_component_short(self):
        # What fits is converted as before.
        for form, text in (("<%N>", f"<{self.value}>"), ("a%-b", "a%-b"),
                           ("%N%N", self.value + "%N"),
                           ("%<.3>N!", self.value[:3] + "!")):
            with self.subTest(form=form):
                self.type(f"/set STATUS_NICK {form}")
                self.assertEqual(self.shown("[%N]END"), f"[{text}]END")
        self.quit()


if __name__ == "__main__":
    unittest.main()
