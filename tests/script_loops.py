#!/usr/bin/env python3
"""Script loops run for as long as their condition holds.

Usage: python3 tests/script_loops.py /absolute/path/to/BitchX
Loopback server only.  /WHILE, /UNTIL and /FOR copied their condition
onto the stack on every pass, so a loop of a few hundred thousand passes
overflowed an 8 MiB stack and killed the client.  The client runs here
with a stack of at most 8 MiB.  Break, continue and return inside loops,
nested loops and loops whose condition is false at the start must work
as before.
"""
import resource
import subprocess
import unittest

import network_regression
from network_regression import Client  # consumes the binary path

STACK = 8 << 20
PASSES = 200000
# Conditions of over 256 bytes: a copy per pass would need more than six
# times STACK, whatever alloca's rounding.  Spaces inside an expression
# are kept by the copy and cost little to evaluate.
PAD = " " * 256
WHILE_COND = f"lcount <{PAD}{PASSES}"
UNTIL_COND = f"lcount =={PAD}0"
assert min(len(WHILE_COND), len(UNTIL_COND)) * PASSES > 6 * STACK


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


class ScriptLoops(unittest.TestCase):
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

    def result(self, command, values):
        """Run a command, then return what $values expands to."""
        c = self.client
        self.step += 1
        tag = f"result-{self.step}"
        c.command(command)
        c.command(f"/eval echo $toupper({tag}) {values}")
        c.wait_output(tag, timeout=60)
        line = c.output.split(tag.upper().encode() + b" ")[1]
        return line.split(b"\n")[0].decode().split()

    # Statements are separated by ";" with no space after it, as in the
    # bundled scripts.
    def test_long_loops(self):
        self.assertEqual(self.result(
            f"/eval @ lcount = 0;while ({WHILE_COND}) {{@ lcount++}}",
            "$lcount"), [str(PASSES)])
        self.assertEqual(self.result(
            f"/until ({UNTIL_COND}) {{@ lcount--}}", "$lcount"), ["0"])
        self.assertEqual(self.result(
            f"/for (@ lcount = 0, {WHILE_COND}, @ lcount++) {{}}",
            "$lcount"), [str(PASSES)])

    def test_break_continue_return(self):
        # /WHILE: continue skips the rest of the body, break leaves.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;while (lcount < 10) {@ lcount++;"
            "if (lcount == 3) {continue};if (lcount == 7) {break};"
            "@ lsum += lcount}",
            "$lcount $lsum"), ["7", "18"])
        # A break leaves the inner loop only.
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ ltotal = 0;while (louter < 3) {@ louter++;"
            "@ linner = 0;while (1) {@ linner++;@ ltotal++;"
            "if (linner == 4) {break}}}",
            "$louter $ltotal"), ["3", "12"])
        # /FOR: continue still runs the iteration part.
        self.assertEqual(self.result(
            "/eval @ lsum = 0;for (@ lcount = 0, lcount < 10, @ lcount++) {"
            "if (lcount == 2) {continue};if (lcount == 6) {break};@ lsum++}",
            "$lcount $lsum"), ["6", "5"])
        # Return leaves the loop and the alias.
        # Nothing after the loop in the alias runs.
        self.assertEqual(self.result(
            "/alias lwhile {@ lcount = 0;@ lafter = 0;while (1) {@ lcount++;"
            "if (lcount == 5) {return $lcount}};@ lafter = 1}",
            "$lwhile() $lcount $lafter"), ["5", "5", "0"])
        self.assertEqual(self.result(
            "/alias lfor {@ lafter = 0;for (@ lcount = 0, 1, @ lcount++) {"
            "if (lcount == 4) {return $lcount}};@ lafter = 1}",
            "$lfor() $lcount $lafter"), ["4", "4", "0"])
        # A return in an alias called from the body ends the alias only:
        # the rest of the body, later passes and what follows still run.
        self.assertEqual(self.result(
            "/eval alias lret {return 1};@ lcount = 0;@ lsum = 0;@ lafter = 0;"
            "while (lcount < 3) {@ lcount++;lret;@ lsum++};@ lafter = 1",
            "$lcount $lsum $lafter"), ["3", "3", "1"])

    def test_do_while(self):
        # /DO ... WHILE catches break and continue as /WHILE does.  The
        # continue is taken while the condition holds either way.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;do {@ lcount++;"
            "if (lcount < 3) {continue};if (lcount == 6) {break};@ lsum++} "
            "while (lcount < 9)",
            "$lcount $lsum"), ["6", "3"])
        # Afterwards /CONTINUE still works in /WHILE, and /RETURN outside
        # an alias is refused instead of stopping later command lines.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;while (lcount < 3) {@ lcount++;"
            "continue;@ lsum++}",
            "$lcount $lsum"), ["3", "0"])
        start = len(self.client.output)
        self.assertEqual(self.result(
            "/return", "$lcount"), ["3"])
        self.assertIn(b"Cannot RETURN here.", self.client.output[start:])
        self.assertEqual(self.result(
            "/eval @ lcount = 1;@ lsum = 1", "$lcount $lsum"), ["1", "1"])
        # A return in an alias leaves the /DO ... WHILE and the alias.
        self.assertEqual(self.result(
            "/alias ldo {@ lcount = 0;@ lafter = 0;do {@ lcount++;"
            "if (lcount == 4) {return $lcount}} while (1);@ lafter = 1}",
            "$ldo() $lcount $lafter"), ["4", "4", "0"])

    def test_do_while_continue(self):
        # /CONTINUE goes on to the condition, as the help for DO says.
        # Each body breaks after 100 passes, so a continue that skips
        # the condition shows as a count over 100 instead of a hang.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;@ lafter = 0;do {@ lcount++;"
            "if (lcount > 100) {break};continue;@ lsum++} while (0);"
            "@ lafter = 1",
            "$lcount $lsum $lafter"), ["1", "0", "1"])
        # Continues once the condition is false: the loop ends there.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;do {@ lcount++;"
            "if (lcount > 100) {break};if (lcount >= 3) {continue};@ lsum++} "
            "while (lcount < 3)",
            "$lcount $lsum"), ["3", "2"])
        # In an alias.
        self.assertEqual(self.result(
            "/alias ldocont {@ lcount = 0;@ lafter = 0;do {@ lcount++;"
            "if (lcount > 100) {break};continue} while (0);@ lafter = 1;"
            "return $lcount}",
            "$ldocont() $lafter"), ["1", "1"])
        # Nested in /WHILE, where the continue was always caught.
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ lcount = 0;@ lafter = 0;while (louter < 2) {"
            "@ louter++;do {@ lcount++;if (lcount > 100) {break};continue} "
            "while (0)};@ lafter = 1",
            "$louter $lcount $lafter"), ["2", "2", "1"])

    def assert_refused_outside(self):
        """BREAK, CONTINUE and RETURN are refused outside loops and aliases.

        A loop that leaves a counter raised or lowered shows here.
        """
        for word in ("BREAK", "CONTINUE", "RETURN"):
            start = len(self.client.output)
            self.result(f"/{word.lower()}", "done")
            self.assertIn(f"Cannot {word} here.".encode(),
                          self.client.output[start:])

    def assert_balanced(self):
        """A loop catches its continue; nothing outside loops catches."""
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;while (lcount < 5) {@ lcount++;"
            "if (lcount == 1) {continue};@ lsum++}",
            "$lcount $lsum"), ["5", "4"])
        self.assert_refused_outside()

    # In the nested cases the outer loop runs every pass and its own
    # continue on the first pass is taken.  The inner loop ends at its
    # second pass, by a break or by its condition; where it continues,
    # it breaks after 100 passes so that a skipped condition shows as a
    # count instead of a hang.
    def test_do_while_in_while(self):
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "while (louter < 3) {@ louter++;@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner == 2) {break};@ lsum++} "
            "while (linner < 5);if (louter == 1) {continue};@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "3", "2"])
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "while (louter < 3) {@ louter++;@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner > 100) {break};continue;"
            "@ lsum++} while (linner < 2);if (louter == 1) {continue};"
            "@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "0", "2"])
        self.assert_refused_outside()

    def test_do_while_in_for(self):
        # A break leaves the inner loop only.
        self.assertEqual(self.result(
            "/eval @ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "for (@ louter = 0, louter < 3, @ louter++) {@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner == 2) {break};@ lsum++} "
            "while (linner < 5);if (louter == 0) {continue};@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "3", "2"])
        # A continue goes on to the inner condition.
        self.assertEqual(self.result(
            "/eval @ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "for (@ louter = 0, louter < 3, @ louter++) {@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner > 100) {break};continue;"
            "@ lsum++} while (linner < 2);if (louter == 0) {continue};"
            "@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "0", "2"])
        self.assert_refused_outside()

    def test_do_while_in_fe(self):
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "fe (a b c) lw {@ louter++;@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner == 2) {break};@ lsum++} "
            "while (linner < 5);if (louter == 1) {continue};@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "3", "2"])
        self.assertEqual(self.result(
            "/eval @ louter = 0;@ ltotal = 0;@ lsum = 0;@ lafter = 0;"
            "fe (a b c) lw {@ louter++;@ linner = 0;"
            "do {@ linner++;@ ltotal++;if (linner > 100) {break};continue;"
            "@ lsum++} while (linner < 2);if (louter == 1) {continue};"
            "@ lafter++}",
            "$louter $ltotal $lsum $lafter"), ["3", "6", "0", "2"])
        self.assert_refused_outside()

    def test_do_while_return(self):
        # A return in an alias called from the body ends the alias only.
        self.assertEqual(self.result(
            "/eval alias lret {return 1;@ lsentinel = 1};@ lsentinel = 0;"
            "@ lcount = 0;@ lsum = 0;@ lafter = 0;"
            "do {@ lcount++;lret;@ lsum += lret()} while (lcount < 3);"
            "@ lafter = 1",
            "$lcount $lsum $lafter $lsentinel"), ["3", "3", "1", "0"])
        # A return from a /DO ... WHILE nested in /FOR leaves both loops
        # and the alias.
        self.assertEqual(self.result(
            "/alias ldofor {@ lafter = 0;"
            "for (@ louter = 0, louter < 3, @ louter++) {@ linner = 0;"
            "do {@ linner++;if (louter == 1 && linner == 2) {return ok}} "
            "while (linner < 3)};@ lafter = 1}",
            "$ldofor() $louter $linner $lafter"), ["ok", "1", "2", "0"])
        # Outside an alias the return is refused and the loop goes on.
        start = len(self.client.output)
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;@ lafter = 0;"
            "do {@ lcount++;return;@ lsum++} while (lcount < 3);@ lafter = 1",
            "$lcount $lsum $lafter"), ["3", "3", "1"])
        self.assertIn(b"Cannot RETURN here.", self.client.output[start:])
        self.assert_refused_outside()

    def test_loops_after_do_while(self):
        # Loops after a finished /DO ... WHILE run as they would without it.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;do {@ lcount++} while (lcount < 3)",
            "$lcount"), ["3"])
        self.assertEqual(self.result(
            "/eval @ lsum = 0;for (@ lcount = 0, lcount < 5, @ lcount++) {"
            "if (lcount == 1) {continue};@ lsum++}",
            "$lcount $lsum"), ["5", "4"])
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;while (lcount < 5) {@ lcount++;"
            "if (lcount == 1) {continue};@ lsum++}",
            "$lcount $lsum"), ["5", "4"])
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;fe (a b c d e) lw {@ lcount++;"
            "if (lcount == 1) {continue};@ lsum++}",
            "$lcount $lsum"), ["5", "4"])
        # A /RETURN here must not stop later command lines and loops.
        self.result("/return", "done")
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;@ lafter = 0;"
            "while (lcount < 3) {@ lcount++;@ lsum++};@ lafter = 1",
            "$lcount $lsum $lafter"), ["3", "3", "1"])

    def test_do_while_in_called_alias(self):
        # An alias that runs a /DO ... WHILE, called from a loop, leaves
        # the caller's loop catching its continue.
        self.client.command(
            "/alias linner {@ lin = 0;"
            "do {@ lin++;if (lin == 1) {continue}} while (lin < 2)}")
        self.assertEqual(self.result(
            "/alias lcaller {@ lcount = 0;@ lsum = 0;while (lcount < 4) {"
            "@ lcount++;linner;if (lcount % 2) {continue};@ lsum++};"
            "return $lcount $lsum}",
            "$lcaller() $lin"), ["4", "2", "2"])
        self.assertEqual(self.result(
            "/eval @ lsum = 0;for (@ lcount = 0, lcount < 4, @ lcount++) {"
            "linner;if (lcount == 0) {continue};@ lsum++}",
            "$lcount $lsum $lin"), ["4", "3", "2"])
        self.assert_balanced()

    def test_plain_do(self):
        # /DO without WHILE runs its commands once and catches nothing.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;do {@ lcount++;@ lcount++};do @ lcount++",
            "$lcount"), ["3"])
        for line, word in (("/do {break}", "BREAK"),
                           ("/do continue", "CONTINUE"),
                           ("/do {return}", "RETURN")):
            start = len(self.client.output)
            self.result(line, "done")
            self.assertIn(f"Cannot {word} here.".encode(),
                          self.client.output[start:])
        # In a loop the break and continue reach the loop.
        self.assertEqual(self.result(
            "/eval @ lcount = 0;@ lsum = 0;while (lcount < 5) {@ lcount++;"
            "do {if (lcount == 1) {continue}};"
            "do if (lcount == 4) {break};@ lsum++}",
            "$lcount $lsum"), ["4", "2"])
        # In an alias the return reaches the alias.
        self.assertEqual(self.result(
            "/alias lplain {@ lafter = 0;do {return a};@ lafter = 1}",
            "$lplain() $lafter"), ["a", "0"])
        self.assertEqual(self.result(
            "/alias lplain {@ lafter = 0;do return b;@ lafter = 1}",
            "$lplain() $lafter"), ["b", "0"])
        self.assert_balanced()

    def test_malformed_do(self):
        # Refused before the body runs or anything is caught.
        self.result("/eval @ lcount = 0", "done")
        for line, error in (("/do {@ lcount++", b"DO: unbalanced {"),
                            ("/do {@ lcount++} while", b"DO: unbalanced ("),
                            ("/do {@ lcount++} while (lcount < 3",
                             b"DO: unbalanced (")):
            start = len(self.client.output)
            self.assertEqual(self.result(line, "$lcount"), ["0"])
            self.assertIn(error, self.client.output[start:])
        self.assert_balanced()

    def test_false_at_start(self):
        # The body never runs; what follows the loop does.
        self.assertEqual(self.result(
            "/eval @ lcount = 5;@ lafter = 0;while (lcount < 3) {@ lcount++};"
            "until (lcount == 5) {@ lcount++};"
            "for (@ lsum = 0, 0, @ lsum++) {@ lcount++};@ lafter = 1",
            "$lcount $lsum $lafter"), ["5", "0", "1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
