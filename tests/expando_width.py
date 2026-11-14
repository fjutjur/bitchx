#!/usr/bin/env python3
"""The width of a variable expansion, $[N]var, with a stack of at most 8 MiB.

Usage: python3 tests/expando_width.py /absolute/path/to/BitchX
Loopback server only.  A script may take N from remote text.  Widths too
large for the stack must not kill the client, positive (pad on the right)
or negative (pad on the left), written out or taken from a variable, with
or without $^ quoting.  Ordinary widths must pad and truncate as before.

The huge widths are expanded in expressions (/@): a command line holding
the padded text is itself copied to the stack when it is run, which this
test does not cover.

The text $^ gives is not checked.  alias.c defines DOUBLE_QUOTE as a
character constant, so the call that expr.c makes to double_quote()
through the module table reaches another function, and what $^ gives is
undefined until that is fixed.  The quoted cases therefore show one
thing only: the client survives $^ at that width.  An empty result
passes, so they cannot tell a quoted expansion that ran from one that
was dropped.  The variable cases follow the same expansion unquoted, in
the same client; its length shows that padding of that width is made,
not that the quoted expansion made it.  The positional case (/qt) has no
such control.
"""
import re
import resource
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes the binary path

STACK = 8 << 20
HUGE = 9000000
# The client's stack is the smaller of STACK and the limit it inherits.
# With STACK, padding of this width fits and quoting it, which needs
# twice as much, does not.  A smaller inherited limit only makes the old
# code fail sooner.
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

    def run_quoted(self, setup, cases):
        """Expand each case unquoted, then quoted, in one client.

        A case is (quote characters, $[N] and name, value, N, pad).  The
        unquoted result, between < and >, must be the value padded to N,
        so that the padding was made at full width just before the
        quoted expansion of the same text.  The quoted result is checked
        only for its < and > and for a length that quoting the padded
        value could give: see the module docstring.
        """
        commands = list(setup)
        for i, (quote, spec, value, width, pad) in enumerate(cases, 1):
            commands += [
                f"/@ big = [<${spec}>]",
                f"/eval echo U{i}=$strlen($big)<$left(4 $big)><$right(4 $big)>",
                f"/@ big = [<$^{quote}{spec}>]",
                f"/eval echo Q{i}=$strlen($big)<$left(1 $big)><$right(1 $big)>"]
        commands.append("/@ big = []")
        output = self.run_commands(*commands)
        for i, (quote, spec, value, width, pad) in enumerate(cases, 1):
            n = abs(width)
            text = value[:n]
            text = "<" + (text.ljust(n, pad) if width > 0 else text.rjust(n, pad)) + ">"
            self.assertIn(b"U%d=%d<%s><%s>\n" % (i, len(text), text[:4].encode(),
                                                 text[-4:].encode()), output)
            shown = re.search(rb"\nQ%d=(\d+)<<><>>\n" % i, output)
            self.assertIsNotNone(shown, f"quoted case {i}: {spec}")
            self.assertLessEqual(int(shown.group(1)), 2 * (len(text) - 2) + 2)

    def test_quoted_widths(self):
        self.run_quoted(
            ("/assign v abc", "/assign x a.b$c"),
            ((".", "[10]v", "abc", 10, " "),
             (".", "[-10]x", "a.b$c", -10, " "),
             ("$", "[3]x", "a.b$c", 3, " "),
             ("_^.", "[-12_]x", "a.b$c", -12, "_")))
        output = self.run_commands(
            "/alias qt echo Q<$^.[6]1><$^.[-6]*>",
            "/qt a.b cd.e")
        self.assertIn(b"\nQ<", output)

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
        self.run_quoted(
            ("/assign v abc", f"/assign w -{HUGE}_"),
            (("_", f"[{QUOTED}_]v", "abc", QUOTED, "_"),
             ("_", f"[-{QUOTED}_]v", "abc", -QUOTED, "_"),
             ("_", f"[{HUGE}_]v", "abc", HUGE, "_"),
             ("_", "[$w]v", "abc", -HUGE, "_")))

    def test_huge_quoted_value(self):
        # Quoting with no width: the value alone is too long for the
        # stack.  Its length is checked before and after.
        output = self.run_commands(
            "/assign v abc",
            f"/@ big = [$[{HUGE}_]v]",
            "/eval echo P1=$strlen($big)<$left(4 $big)><$right(4 $big)>",
            "/@ q = [<$^_big>]",
            "/eval echo P2=$strlen($q)<$left(1 $q)><$right(1 $q)>",
            "/eval echo P3=$strlen($big)",
            "/@ big = []",
            "/@ q = []")
        self.assertIn(b"P1=%d<abc_><____>\n" % HUGE, output)
        shown = re.search(rb"\nP2=(\d+)<<><>>\n", output)
        self.assertIsNotNone(shown)
        self.assertLessEqual(int(shown.group(1)), 2 * HUGE + 2)
        self.assertIn(b"P3=%d\n" % HUGE, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
