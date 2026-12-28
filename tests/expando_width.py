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

The quoted cases check what $^ gives: the whole text for small widths,
the length and both ends for huge ones.  Each variable case first runs
the same expansion unquoted, in the same client, and checks it the same
way, so the padding is known to be made at full width before it is
quoted.  The positional case (/qt) is checked exactly.  $^ itself, apart
from widths, is covered by tests/expando_quote.py.
"""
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
if not (QUOTED < STACK < 2 * QUOTED):
    raise AssertionError


def quote(text, chars):
    """What $^ makes of text: \\ before each of chars, and $$ for $."""
    return text.translate({ord(c): ("$$" if c == "$" else "\\" + c)
                           for c in chars})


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

    def test_repeat_without_args(self):
        # At top level subargs is NULL.  Five spaces count as zero.
        output = self.run_commands("/repeat $[5]* echo unexpected-repeat")
        self.assertNotIn(b"unexpected-repeat\n", output)

    def test_switch_without_args(self):
        # /eval supplies an empty string instead of NULL.  Compare both
        # with five spaces, using $chr because /switch trims its labels.
        spaces = "$chr(32 32 32 32 32)"
        output = self.run_commands(
            "/eval echo baseline[$[5]*]",
            f"/switch ($[5]*) {{({spaces}) {{echo positive}}}}",
            f"/switch ($[-5]*) {{({spaces}) {{echo negative}}}}",
            f"/switch ($^x[5]*) {{({spaces}) {{echo quoted}}}}",
            f"/switch ({spaces}) {{($[5]*) {{echo label}}}}",
            # Here ^ quotes a double quote in x, leaving "[5]* literal.
            "/assign x abc",
            r'/switch ($^"x"[5]*) {(abc"[5]\\*) {echo literal}}')
        for line in (b"baseline[     ]", b"positive", b"negative", b"quoted",
                     b"label", b"literal"):
            self.assertIn(b"\n" + line + b"\n", b"\n" + output)

    def run_quoted(self, setup, cases):
        """Expand each case unquoted, then quoted, in one client.

        A case is (quote characters, $[N] and name, value, N, pad).  The
        unquoted result, between < and >, must be the value padded to N,
        so the padding is made at full width just before the quoted
        expansion of the same text.  The quoted result must be that
        padded text with $^ applied: compared whole when it is short,
        by its length and its first and last four bytes when not.
        """
        commands = list(setup)
        for i, (chars, spec, value, width, pad) in enumerate(cases, 1):
            commands += [
                f"/@ big = [<${spec}>]",
                f"/eval echo U{i}=$strlen($big)<$left(4 $big)><$right(4 $big)>",
                f"/@ big = [<$^{chars}{spec}>]",
                f"/eval echo Q{i}=$strlen($big)<$left(4 $big)><$right(4 $big)>"]
            if abs(width) <= 64:
                commands.append(f"/eval echo F{i}=$big")
        commands.append("/@ big = []")
        output = b"\n" + self.run_commands(*commands)
        for i, (chars, spec, value, width, pad) in enumerate(cases, 1):
            n = abs(width)
            text = value[:n]
            text = text.ljust(n, pad) if width > 0 else text.rjust(n, pad)
            for tag, shown in (("U", "<" + text + ">"),
                               ("Q", "<" + quote(text, chars) + ">")):
                self.assertIn(b"\n%s%d=%d<%s><%s>\n" % (
                    tag.encode(), i, len(shown), shown[:4].encode(),
                    shown[-4:].encode()), output, f"case {i}: {spec}")
            if n <= 64:
                self.assertIn(b"\nF%d=<%s>\n" % (
                    i, quote(text, chars).encode()), output)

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
        self.assertIn(rb"Q<cd\.e  ><a\.b cd>" + b"\n", output)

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
            "/eval echo P2=$strlen($q)<$left(5 $q)><$right(5 $q)>",
            "/eval echo P3=$strlen($big)",
            "/@ big = []",
            "/@ q = []")
        self.assertIn(b"P1=%d<abc_><____>\n" % HUGE, output)
        # abc, then each of the HUGE - 3 pad characters quoted.
        self.assertIn(b"\nP2=%d<<abc\\><\\_\\_>>\n" % (2 + 3 + 2 * (HUGE - 3)),
                      output)
        self.assertIn(b"P3=%d\n" % HUGE, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
