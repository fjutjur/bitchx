#!/usr/bin/env python3
"""A /WHO refused for a bad option frees what it had collected.

Usage: python3 tests/who_parse_cleanup.py /absolute/path/to/BitchX
Loopback server only.  An option with its argument missing ends /WHO after
earlier options have been stored.  Repeated, that must not make the client
grow, must send nothing, and must leave the next /WHO working.
"""
import unittest

from compat import resident_kb
from network_regression import Client  # consumes the binary path

# Every refusal drops one entry with TEXT stored in it.
TEXT = "x" * 1000
WARM = 4000
REPEATS = 20000
LIMIT_KB = 2048
assert REPEATS * len(TEXT) > 8 * LIMIT_KB * 1024

REFUSED = {
    "-": b"Unknown or missing flag",
    "/": b"Unknown or missing flag",
    "-host": b"WHO -HOST: missing argument",
    "-server": b"WHO -SERVER: missing argument",
    "-name": b"WHO -NAME: missing argument",
    "-realname": b"WHO -REALNAME: missing argument",
    "-nick": b"WHO -NICK: missing argument",
}
# The other options that store a string; an unknown one is kept as it is.
STORED = (f"-end {{{TEXT}}}", f"-host {TEXT}", f"-server {TEXT}", f"-name {TEXT}",
          f"-realname {TEXT}", f"-nick {TEXT}", f"-{TEXT}")


class WhoParseCleanup(unittest.TestCase):
    def setUp(self):
        self.client = Client(measure_rss=True)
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

    def barrier(self):
        self.step += 1
        # Waits for the repeats before it, however slow the build.
        self.client.wait_output(f"who-{self.step}", timeout=60)

    def repeat(self, count, command):
        """Run a command count times; the client's size after them."""
        self.client.command(f"/repeat {count} {command}")
        self.barrier()
        return resident_kb(self.client.process.pid)

    def assert_who_works(self):
        c = self.client
        asked = len(c.received)
        shown = len(c.output)
        c.command("/who -line {echo $toupper(who-line) $2} "
                  "-end {echo $toupper(who-done)} #c")
        c.wait_wire(lambda line: line.startswith(b"WHO "))
        c.send(b":s 352 bxreview #c user host.example s alice H :0 Alice\r\n"
               b":s 315 bxreview #c :End of /WHO list.\r\n")
        c.barrier(f"who-reply-{self.step}")
        output = bytes(c.output[shown:])
        self.assertEqual(output.count(b"WHO-LINE"), 1, output)
        self.assertEqual(output.count(b"WHO-DONE"), 1, output)
        self.assertEqual([line.split() for line in c.received[asked:]
                          if line.startswith(b"WHO")], [[b"WHO", b"#c"]])

    def check(self, command, message):
        c = self.client
        asked = len(c.received)
        shown = len(c.output)
        # The warm-up is long enough to fill ASan's bounded quarantine.
        before = self.repeat(WARM, command)
        after = self.repeat(REPEATS, command)
        self.assertEqual(c.output[shown:].count(message), WARM + REPEATS)
        self.assertLess(after - before, LIMIT_KB, (before, after))
        self.assertFalse([line for line in c.received[asked:]
                          if line.startswith(b"WHO")])
        self.assert_who_works()

    def test_refused_option_frees_the_entry(self):
        for option, message in REFUSED.items():
            with self.subTest(option=option):
                self.check(f"who -line {{{TEXT}}} {option}", message)

    def test_every_stored_string_is_freed(self):
        for stored in STORED:
            with self.subTest(stored=stored[:10]):
                self.check(f"who {stored} -host", REFUSED["-host"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
