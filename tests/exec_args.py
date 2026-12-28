#!/usr/bin/env python3
"""/EXEC -DIRECT and /EXEC -START hand every argument to the program.

Both build the argument vector in the forked child, in an array that grows
by five slots at a time.  The terminating NULL needs a slot of its own, also
when the number of arguments is a multiple of five.

The program started is a small script that writes down its arguments.  A
child stopped by a sanitizer never gets as far as running it, so its record
stays missing, and the report arrives with the client's own output.

Only an AddressSanitizer client can show a terminator written past the
array.  In a plain build that write normally does no visible harm before
the program replaces the child, and this test passes with or without it;
there it checks only that no argument is lost, added or changed.

Usage: python3 tests/exec_args.py /absolute/path/to/BitchX
"""
from pathlib import Path
import tempfile
import time
import unittest

from network_regression import Client  # consumes binary path


# The record appears under its final name only once it is complete.
RECORDER = '''#!/bin/sh
printf '%s\\n' "$@" > "$1.part" && mv "$1.part" "$1"
'''

# Counts include the program itself.
COUNTS = (4, 5, 6, 9, 10, 11)


class ExecArgs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bx-exec-args-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.program = self.work / "record"
        self.program.write_text(RECORDER, encoding="ascii")
        self.program.chmod(0o700)
        self.client = Client()
        self.addCleanup(self.client.close)

    def run_program(self, how, count):
        c = self.client
        record = self.work / f"{how}-{count}"
        words = [str(record)] + [f"word{n}" for n in range(2, count)]
        start = len(c.output)
        c.command(f"/exec -{how} {self.program} {' '.join(words)}")
        end = time.monotonic() + 15
        # A report is complete at its last line; do not wait longer for a
        # child that will not run the program.
        while not record.exists() and b"ABORTING" not in c.output[start:]:
            self.assertIsNone(c.process.poll(), c.output[-4000:])
            if time.monotonic() >= end:
                break
            time.sleep(0.02)
        said = c.output[start:].decode(errors="replace")
        self.assertNotIn("AddressSanitizer", said)
        self.assertNotIn("runtime error:", said)
        self.assertTrue(record.exists(), "the program did not run: " + said)
        self.assertEqual(record.read_text(encoding="utf-8").splitlines(), words)

    def test_arguments(self):
        for how in ("direct", "start"):
            for count in COUNTS:
                with self.subTest(how=how, count=count):
                    self.run_program(how, count)
        self.client.barrier("done")


if __name__ == "__main__":
    unittest.main(verbosity=2)
