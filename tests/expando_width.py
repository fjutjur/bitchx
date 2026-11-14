#!/usr/bin/env python3
"""The width of a variable expansion, $[N]var, with a stack of 8 MiB.

Usage: python3 tests/expando_width.py /absolute/path/to/BitchX
Loopback server only.  A script may take N from remote text.  Widths too
large for the stack must not kill the client, positive (pad on the right)
or negative (pad on the left), written out or taken from a variable, with
or without $^ quoting.  Ordinary widths must pad and truncate as before.

The huge widths are expanded in expressions (/@): a command line holding
the padded text is itself copied to the stack when it is run, which this
test does not cover.

What $^ gives is not checked, only that the client survives it: in the
client, alias.c defines DOUBLE_QUOTE as a character constant, so the
double_quote() that expr.c calls through the module table is the wrong
function and does not quote.
"""
import resource
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes the binary path

STACK = 8 << 20
HUGE = 9000000
# Padding of this width fits the stack; quoting it needs twice as much,
# which does not.
QUOTED = 5000000
assert QUOTED < STACK < 2 * QUOTED


def limit_stack():
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    if soft == resource.RLIM_INFINITY or soft > STACK:
        resource.setrlimit(resource.RLIMIT_STACK, (STACK, hard))


class StackClient(Client):
    """The fixture's client, with a stack of at most STACK bytes."""
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            kwargs["preexec_fn"] = limit_stack
            return real(args, **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


class ExpandoWidth(unittest.TestCase):
    def setUp(self):
        self.client = StackClient()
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

    def run_commands(self, *commands):
        c = self.client
        start = len(c.output)
        for command in commands:
            c.command(command)
        self.step += 1
        c.barrier(f"width-{self.step}")
        return bytes(c.output[start:])

    def test_ordinary_widths(self):
        # The expected lines are what the client showed before the
        # padding moved off the stack.
        output = self.run_commands(
            "/assign v abc",
            "/assign x abc",
            "/assign longword longword",
            "/eval echo W1<$[5]v>",
            "/eval echo W2<$[-5]v>",
            "/eval echo W3<$[2]v>",
            "/eval echo W4<$[-2]v>",
            "/eval echo W5<$[5.]v>",
            "/eval echo W6<$[0]v>",
            "/assign w 6",
            "/eval echo W7<$[$w]v>",
            "/assign w -6",
            "/eval echo W8<$[$w]v>",
            "/eval echo W9<$[10]x><$[-10]x><$[3]longword><$[-3]longword>",
            "/eval echo W10<$[1]v><$[-1]v><$[-12_]longword><$[-10.]x>",
            "/assign w -7*",
            "/eval echo W11<$[$w]v><$[8](v)><$[-8]{v}><$[5]$><$[-5]$>",
            "/alias wt echo W12<$[5]0><$[-6]1-><$[3]*><$[-3]1>",
            "/wt a.b cd e.f",
            "/@ r = [$[-7]longword]",
            "/eval echo W13<$r><$strlen($r)>")
        for shown in (b"W1<abc  >", b"W2<  abc>", b"W3<ab>", b"W4<ab>",
                      b"W5<abc..>", b"W6<abc>", b"W7<abc   >", b"W8<   abc>",
                      b"W9<abc       ><       abc><lon><lon>",
                      b"W10<a><a><____longword><.......abc>",
                      b"W11<****abc><abc     ><     abc><$    ><    $>",
                      b"W12<a.b  ><cd e.f><a.b>< cd>",
                      b"W13<longwor><7>"):
            self.assertIn(shown + b"\n", output)

    def test_quoted_widths(self):
        output = self.run_commands(
            "/assign v abc",
            "/assign x a.b$c",
            "/eval echo Q1<$^.[10]v><$^.[-10]x><$^$[3]x><$^_^.[-12_]x>",
            "/alias qt echo Q2<$^.[6]1><$^.[-6]*>",
            "/qt a.b cd.e")
        for shown in (b"Q1<", b"Q2<"):
            self.assertIn(shown, output)

    def test_huge_widths(self):
        output = self.run_commands(
            "/assign v abc",
            f"/@ big = [$[{HUGE}]v]",
            "/eval echo H1=$strlen($big)<$left(3 $big)>",
            f"/@ big = [$[-{HUGE}]v]",
            "/eval echo H2=$strlen($big)<$right(3 $big)>",
            f"/assign w {HUGE}",
            "/@ big = [$[$w]v]",
            "/eval echo H3=$strlen($big)<$left(3 $big)>",
            f"/assign w -{HUGE}",
            "/@ big = [$[$w]v]",
            "/eval echo H4=$strlen($big)<$right(3 $big)>",
            "/@ big = []")
        for n in (1, 2, 3, 4):
            self.assertIn(b"H%d=%d<abc>\n" % (n, HUGE), output)

    def test_huge_quoted_widths(self):
        output = self.run_commands(
            "/assign v abc",
            f"/@ big = [$^_[{QUOTED}_]v]",
            "/eval echo QH1=$strlen($big)",
            f"/@ big = [$^_[-{QUOTED}_]v]",
            "/eval echo QH2=$strlen($big)",
            f"/@ big = [$^_[{HUGE}_]v]",
            "/eval echo QH3=$strlen($big)",
            f"/assign w -{HUGE}_",
            "/@ big = [$^_[$w]v]",
            "/eval echo QH4=$strlen($big)",
            # Quoting with no width: the value alone is too long.
            f"/@ big = [$[{HUGE}_]v]",
            "/@ big = [$^_big]",
            "/eval echo QH5=$strlen($big)",
            "/@ big = []")
        for n in (1, 2, 3, 4, 5):
            self.assertIn(b"QH%d=" % n, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
