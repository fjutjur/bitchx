#!/usr/bin/env python3
"""$uniq() on a long word list runs in bounded stack and keeps its result.

Usage: python3 tests/uniq_stack.py /absolute/path/to/BitchX
Scripts pass words from the network (nick lists, message text) to
$uniq().  It used to copy the result built so far onto the stack once
per word, which killed the client with SIGSEGV from about 2000 words
under an 8 MiB stack.  The client runs in dumb mode, not connected
(-N), with a temporary HOME. Its stack limit is the smaller of 8 MiB
and the inherited hard limit.
"""
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import unittest

binary = str(Path(sys.argv.pop(1)).resolve())
STACK = 8 * 1024 * 1024
WORDS = 4000


def limit_stack():
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    soft = STACK if hard == resource.RLIM_INFINITY else min(STACK, hard)
    resource.setrlimit(resource.RLIMIT_STACK, (soft, hard))


# The token before each result is upper-cased by the client, so the
# command line itself can never be mistaken for the result.
COMMANDS = [
    # Every word new: the result grows to the whole list.
    f"/eval echo $toupper(uniq-new) $#uniq($jot(1 {WORDS})) "
    f"$leftw(2 $uniq($jot(1 {WORDS}))) $rightw(2 $uniq($jot(1 {WORDS})))",
    # The same list twice, the second time reversed: every word of the
    # second half is a duplicate of a long result.
    f"/eval echo $toupper(uniq-dup) $#uniq($jot(1 {WORDS}) $jot({WORDS} 1)) "
    f"$rightw(2 $uniq($jot(1 {WORDS}) $jot({WORDS} 1)))",
    # First occurrence kept, case-insensitive, quoted words split by a
    # later pass, extra spaces dropped.
    '/eval echo $toupper(uniq-small) [$uniq(b  a B c a "x y" x)] [$uniq()] [$uniq(one)]',
]


class UniqStack(unittest.TestCase):
    def test_uniq(self):
        with tempfile.TemporaryDirectory(prefix="bitchx-uniq-") as td:
            home = Path(td)
            (home / ".BitchX").mkdir(mode=0o700)
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
            env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home), TERM="xterm",
                       ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
            script = "".join(line + "\n" for line in COMMANDS + ["/quit uniq done"])
            proc = subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                                   "127.0.0.1:1"], cwd=home, env=env,
                                  input=script.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, preexec_fn=limit_stack,
                                  timeout=60)

        output = proc.stdout
        tail = output[-3000:].decode(errors="replace")
        self.assertEqual(proc.returncode, 0, tail)
        self.assertNotIn(b"ERROR: AddressSanitizer", output)
        self.assertNotIn(b"runtime error:", output)
        lines = output.splitlines()
        last = f"{WORDS - 1} {WORDS}".encode()
        self.assertIn(b"UNIQ-NEW %d 1 2 %s" % (WORDS, last), lines, tail)
        self.assertIn(b"UNIQ-DUP %d %s" % (WORDS, last), lines, tail)
        self.assertIn(b"UNIQ-SMALL [b a c x y] [] [one]", lines, tail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
