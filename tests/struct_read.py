#!/usr/bin/env python3
"""Script reads of client structures: $WINDOW()->FIELD and the like.

Usage: python3 tests/struct_read.py /absolute/path/to/BitchX
Imports Client from network_regression.  Loopback only.  Reading a field,
or a whole structure, must give its value and must not leave the string
it was built in allocated: a script that polls a field would otherwise
grow the client without bound.
"""
import unittest

from compat import resident_kb
from network_regression import Client  # consumes binary path from argv

# One read per lookup path: a single field, a whole structure, a whole
# structure with a nested list, and a field that does not exist.
READS = ("$WINDOW()->REFNUM", "$WINDOW()->", "$SERVER(0)->", "$WINDOW()->NOSUCH")
LOOPS = 20000
ROUNDS = 3
# Leaking the strings these reads build costs about 280 bytes a pass, some
# 16M over the measured rounds; a client that frees them stays flat.
SLACK_KB = 1024


class StructRead(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def echoed(self, tag, text):
        c = self.client
        c.command(f"/eval echo {tag}=<{text}>")
        c.barrier(tag.lower())
        lines = [line for line in c.output.decode(errors="replace").splitlines()
                 if line.startswith(tag + "=")]
        self.assertTrue(lines, c.output[-2000:])
        return lines[-1][len(tag) + 2:-1]

    def test_values(self):
        self.assertEqual(self.echoed("REFNUM", "$WINDOW()->REFNUM"), "1")
        self.assertEqual(self.echoed("NICKNAME", "$SERVER(0)->NICKNAME"), "bxreview")
        self.assertEqual(self.echoed("NOSUCH", "$WINDOW()->NOSUCH"), "")
        self.assertEqual(self.echoed("EMPTY", "$WINDOW()->QUERY_NICK"), "")
        self.assertTrue(self.echoed("WHOLE", "$WINDOW()->").startswith("1,"))
        self.assertEqual(self.echoed("SET", "$WINDOW()->PROMPT[bx]"), "bx")
        self.assertEqual(self.echoed("GET", "$WINDOW()->PROMPT"), "bx")

    def read_loop(self, tag):
        c = self.client
        body = ";".join(f"@x = [{read}]" for read in READS)
        c.command(f"/eval @i = 0;while (i < {LOOPS}) {{{body};@i++}}")
        self.assertEqual(self.echoed(tag, "$i"), str(LOOPS))

    def test_reads_do_not_grow_memory(self):
        # The first round settles the heap, and /WHILE's stack, at their
        # working size.
        self.read_loop("WARM")
        before = resident_kb(self.client.process.pid)
        for n in range(ROUNDS):
            self.read_loop(f"ROUND{n}")
        grown = resident_kb(self.client.process.pid) - before
        self.assertLess(grown, SLACK_KB,
                        f"{ROUNDS * LOOPS} passes of {len(READS)} reads grew the client by {grown}K")


if __name__ == "__main__":
    unittest.main(verbosity=2)
