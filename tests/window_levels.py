#!/usr/bin/env python3
"""Window levels and the levels of lastlog lines, on a full-screen client.

Usage: python3 tests/window_levels.py /absolute/path/to/BitchX
Disconnected (-N) and on a pseudo-terminal: a dumb client has only one
window.  Each case runs a script that writes what it reads to a file.

/WINDOW LEVEL with DEBUG (bit 31) set bits 32 to 63 of the window level as
well, on 64-bit hosts.  Those bits also took part in clearing a level from
the other windows of the server.  Without them, levels that a script
wrote with bits 32 and up of their own are kept where they were cleared,
and a window keeping DEBUG loses it whole.  Each case gives the result
before the change in its comment.

$line(N -LEVEL) used the level bits of a line as an index into the table
of level names.  It gave the wrong name for the first levels, read past
the table for the others and crashed on DEBUG.  /XECHO -LEVEL DEBUG also
set bits 32 to 63 of the message level, so a window logging only such
bits took the line.
"""
import os
from pathlib import Path
import pty
import fcntl
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

from compat import long_bits, report

BINARY = str(Path(sys.argv.pop(1)).resolve())
WIDE = long_bits(BINARY) > 32
wide_only = unittest.skipUnless(WIDE, "long is 32 bits")


class WindowLevels(unittest.TestCase):
    def run_script(self, lines):
        """Run lines as a /LOAD script; return what it wrote, by key."""
        with tempfile.TemporaryDirectory(prefix="bitchx-window-levels-") as directory:
            home = Path(directory)
            (home / "levels.bx").write_text(
                "@fd = open(results W)\n" + "\n".join(lines) +
                "\n@close($fd)\n@fd = open(done W)\n@close($fd)\n")
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
            env = {k: v for k, v in os.environ.items() if not k.startswith("IRC")}
            env.update(HOME=directory, IRCLIB=directory, IRCPATH=directory,
                       TERM="xterm", LC_ALL="C")
            child = subprocess.Popen([BINARY, "-N", "-q", "-n", "bxlevels", "127.0.0.1:1"],
                                     cwd=directory, env=env, stdin=slave, stdout=slave,
                                     stderr=slave, start_new_session=True)
            os.close(slave)
            output = bytearray()

            def pump(until, seconds):
                end = time.monotonic() + seconds
                while not until() and time.monotonic() < end:
                    if select.select([master], [], [], 0.1)[0]:
                        try:
                            data = os.read(master, 65536)
                        except OSError:
                            return
                        if not data:
                            return
                        output.extend(data)

            try:
                pump(lambda: b"bxlevels" in output, 5)
                os.write(master, b"/load levels.bx\n")
                pump(lambda: (home / "done").exists(), 10)
                self.assertTrue((home / "done").exists(), bytes(output[-2000:]))
                results = dict(line.split(" ", 1)
                               for line in (home / "results").read_text().splitlines())
                os.write(master, b"/quit window levels complete\n")
                pump(lambda: child.poll() is not None, 5)
                child.wait(timeout=5)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                os.close(master)
            self.assertEqual(child.returncode, 0, bytes(output[-2000:]))
            self.assertNotIn(b"runtime error:", output)
            self.assertNotIn(b"ERROR: AddressSanitizer", output)
            return results

    @wide_only
    def test_debug_to_other_window(self):
        # Window 2 holds 4294967296; window 1 is given DEBUG.  Window 2
        # was cleared to 0 (NONE); it now keeps its bit 32, which has no
        # name.
        got = self.run_script([
            "window new",
            "@write($fd SET $WINDOW(2)->WINDOW_LEVEL[4294967296])",
            "window refnum 1 level debug",
            "@write($fd W1 $WINDOW(1)->WINDOW_LEVEL)",
            "@write($fd W2 $WINDOW(2)->WINDOW_LEVEL)",
            "@write($fd N2 <$winlevel(2)>)"])
        self.assertEqual(got, {"SET": "4294967296", "W1": "2147483648",
                               "W2": "4294967296", "N2": "<>"})

    @wide_only
    def test_add_debug_to_wide_level(self):
        # +DEBUG on a window holding 4294967296 set every bit from 31 up
        # (18446744071562067968); it now adds bit 31 alone.
        got = self.run_script([
            "@write($fd SET $WINDOW(1)->WINDOW_LEVEL[4294967296])",
            "window level +debug",
            "@write($fd W1 $WINDOW(1)->WINDOW_LEVEL)",
            "@write($fd N1 <$winlevel(1)>)"])
        self.assertEqual(got, {"SET": "4294967296", "W1": "6442450944", "N1": "<DEBUG>"})

    @wide_only
    def test_other_window_takes_debug(self):
        # Window 1 has DEBUG; 2147483648 (DEBUG) is written to window 2 and
        # MSGS added there.  Window 1 lost bit 31 but kept bits 32 to 63
        # (18446744069414584320, no name); it now reads 0 (NONE).
        got = self.run_script([
            "window new",
            "window refnum 1 level debug",
            "@write($fd SET $WINDOW(2)->WINDOW_LEVEL[2147483648])",
            "window refnum 2 level +msgs",
            "@write($fd W1 $WINDOW(1)->WINDOW_LEVEL)",
            "@write($fd N1 <$winlevel(1)>)",
            "@write($fd W2 $WINDOW(2)->WINDOW_LEVEL)",
            "@write($fd N2 <$winlevel(2)>)"])
        self.assertEqual(got, {"SET": "2147483648", "W1": "0", "N1": "<NONE>",
                               "W2": "2147483652", "N2": "<MSGS DEBUG>"})

    def check_line_levels(self, *levels):
        """Log a line at each level; $line() must name that level."""
        # ALL leaves DEBUG out.
        lines = ["window lastlog_level all,debug"]
        for number, level in enumerate(levels):
            lines += [f"xecho -level {level} text{number}",
                      f"@write($fd L{number} <$line(1 -LEVEL)>)"]
        self.assertEqual(self.run_script(lines),
                         {f"L{number}": f"<text{number} {level.replace(',', ' ')}>"
                          for number, level in enumerate(levels)})

    def test_line_level_low(self):
        # Gave PUBLIC, MSGS and WALLS, and for the two together NOTES.
        self.check_line_levels("CRAP", "PUBLIC", "MSGS", "PUBLIC,MSGS")

    def test_line_level_wallops(self):
        # Index 32, the first past the table.
        self.check_line_levels("WALLOPS")

    def test_line_level_snotes(self):
        # Index 256.
        self.check_line_levels("SNOTES")

    def test_line_level_debug(self):
        # Index -2147483648: the client crashed.
        self.check_line_levels("DEBUG")

    @wide_only
    def test_debug_not_logged_by_wide_level(self):
        # The window logs bit 32 only.  It took the DEBUG line.
        got = self.run_script([
            "window lastlog_level all,debug",
            "xecho -level debug before",
            "@write($fd SET $WINDOW()->LASTLOG_LEVEL[4294967296])",
            "xecho -level debug after",
            "@write($fd LINE <$line(1)>)"])
        self.assertEqual(got, {"SET": "4294967296", "LINE": "<before>"})


if __name__ == "__main__":
    # Where long is 32 bits a level has no bits 32 and up.  Say so where
    # run.sh counts it, or a strict run would pass without these cases.
    if not WIDE:
        report("SKIP", "4 cases: long is 32 bits, a level has no bits 32 and up")
    unittest.main(verbosity=2)
