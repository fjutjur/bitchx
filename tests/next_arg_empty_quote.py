#!/usr/bin/env python3
"""Empty quoted words must leave the rest of the argument list intact.

Usage: python3 tests/next_arg_empty_quote.py /path/to/BitchX
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

binary = str(Path(sys.argv.pop(1)).resolve())

# Expand the spaces inside /FE so the parser for (...) can't trim them.
# Count iterations without printing in case the tokenizer stops advancing.
COMMANDS = r'''
/fe (a "" b "" c) x {echo $toupper(visit) <$x>}
/assign var "" b c
/eval echo $toupper(shift) <$shift(var)> <$var>
/eval echo $toupper(sort) <$sort(c "" a b)>
/eval echo $toupper(uniq) <$uniq(c "" a b)>
/eval echo $toupper(remw) <$remw("" foo bar baz)>
/fe ("a""b" "c d" "a\\" b" "open) x {echo $toupper(quoted) <$x>}
/@ blanks = [   ]
/@ count = 0
/fe ($blanks) x {@ count++}
/eval echo $toupper(spaces) $count
/@ count = 0
/fe (a$blanks) x {@ count++}
/eval echo $toupper(trailing) $count
/quit regression complete
'''


class NextArgEmptyQuote(unittest.TestCase):
    def test_arguments(self):
        with tempfile.TemporaryDirectory(prefix="bitchx-args-") as home:
            (Path(home) / ".BitchX").mkdir(mode=0o700)
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
            env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm",
                       ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
            proc = subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                                   "127.0.0.1:1"], cwd=home, env=env,
                                  input=COMMANDS.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=30)

        self.assertEqual(proc.returncode, 0, proc.stdout)
        lines = proc.stdout.splitlines()
        self.assertEqual([line for line in lines if line.startswith(b"VISIT ")],
                         [b"VISIT <a>", b"VISIT <>", b"VISIT <b>", b"VISIT <>", b"VISIT <c>"])
        self.assertIn(b"SHIFT <> <b c>", lines)
        self.assertIn(b"SORT <a b c>", lines)
        self.assertIn(b"UNIQ <c  a b>", lines)
        self.assertIn(b"REMW <>", lines)
        self.assertEqual([line for line in lines if line.startswith(b"QUOTED ")],
                         [b"QUOTED <a>", b"QUOTED <b>", b"QUOTED <c d>",
                          br'QUOTED <a\" b>', b"QUOTED <open>"])
        self.assertIn(b"SPACES 1", lines)
        self.assertIn(b"TRAILING 2", lines)


if __name__ == "__main__":
    unittest.main(verbosity=2)
