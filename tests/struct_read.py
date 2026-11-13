#!/usr/bin/env python3
"""Script reads of client structures: $WINDOW()->FIELD and the like.

Usage: python3 tests/struct_read.py /absolute/path/to/BitchX
Imports Client from network_regression.  Loopback only.  Reading a field,
or a whole structure, must give its value and must not leave the string
it was built in allocated: a script that polls a field would otherwise
grow the client without bound.
"""
import subprocess
import unittest

from compat import resident_kb
import network_regression
from network_regression import Client  # consumes binary path from argv

# One read per lookup path: a single field, a whole structure, the ban
# and channel lists of a joined channel, and a field that does not exist.
# $CHANNEL()->NICK is checked for its value only: that lookup also leaks
# its sorted copy of the nick list, which is a separate fault.
READS = ("$WINDOW()->REFNUM", "$WINDOW()->", "$CHANNEL(#x)->BANS",
         "$SERVER(0)->CHANNEL", "$WINDOW()->NOSUCH")
LOOPS = 20000
ROUNDS = 3
# Leaking the strings these reads build costs about 190 bytes a pass, some
# 11M over the measured rounds; a client that frees them stays flat.
SLACK_KB = 1024


class SmallQuarantineClient(Client):
    """The fixture's client with ASan's quarantine of freed blocks kept
    small.  At its default size the quarantine grows the resident size of
    a sanitizer build that frees everything; other builds ignore it."""
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            env = kwargs["env"]
            env["ASAN_OPTIONS"] = ":".join(
                filter(None, (env.get("ASAN_OPTIONS"), "quarantine_size_mb=1")))
            return real(args, **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


class StructRead(unittest.TestCase):
    def setUp(self):
        self.client = SmallQuarantineClient()
        self.addCleanup(self.client.close)
        # On #x with peer, which the client learns from WHO, and one ban.
        self.client.send(
            b":bxreview!u@h JOIN :#x\r\n"
            b":test.local 352 bxreview #x u h test.local bxreview H@ :0 me\r\n"
            b":test.local 352 bxreview #x pu ph test.local peer H :0 peer\r\n"
            b":test.local 315 bxreview #x :End of WHO\r\n"
            b":peer!pu@ph MODE #x +b *!*@bad.example\r\n")
        self.client.barrier("joined")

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
        self.assertEqual(sorted(self.echoed("NICKS", "$CHANNEL(#x)->NICK").split(",")),
                         ["bxreview", "peer"])
        self.assertEqual(self.echoed("BANS", "$CHANNEL(#x)->BANS"), "*!*@bad.example")
        self.assertEqual(self.echoed("CHANNELS", "$SERVER(0)->CHANNEL"), "#x")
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
