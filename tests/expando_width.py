#!/usr/bin/env python3
"""The width of a variable expansion, $[N]var, with a stack of 8 MiB.

Usage: python3 tests/expando_width.py /absolute/path/to/BitchX
Loopback server only.  A script may take N from remote text.  Widths too
large for the stack must not kill the client, positive (pad on the right)
or negative (pad on the left), written out or taken from a variable.
Ordinary widths must pad and truncate as before.

The huge widths are expanded in expressions (/@): a command line holding
the padded text is itself copied to the stack when it is run, which this
test does not cover.
"""
import resource
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes the binary path

STACK = 8 << 20
HUGE = 9000000


def cap_stack():
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    if hard != resource.RLIM_INFINITY and hard < STACK:
        return
    resource.setrlimit(resource.RLIMIT_STACK, (STACK, hard))


class StackClient(Client):
    """The fixture's client, started with an 8 MiB stack."""
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            kwargs["preexec_fn"] = cap_stack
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
        output = self.run_commands(
            "/assign v abc",
            "/eval echo W1<$[5]v>",
            "/eval echo W2<$[-5]v>",
            "/eval echo W3<$[2]v>",
            "/eval echo W4<$[-2]v>",
            "/eval echo W5<$[5.]v>",
            "/eval echo W6<$[0]v>",
            "/assign w 6",
            "/eval echo W7<$[$w]v>",
            "/assign w -6",
            "/eval echo W8<$[$w]v>")
        for shown in (b"W1<abc  >", b"W2<  abc>", b"W3<ab>", b"W4<ab>",
                      b"W5<abc..>", b"W6<abc>", b"W7<abc   >", b"W8<   abc>"):
            self.assertIn(shown + b"\n", output)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
