#!/usr/bin/env python3
"""Syntax errors must leave the caller's local variables and alias name intact.

Usage: python3 tests/local_stack.py /absolute/path/to/BitchX
"""
import unittest

from network_regression import Client  # consumes the binary path


class LocalStack(unittest.TestCase):
    def setUp(self):
        self.client = Client()

    def tearDown(self):
        c = self.client
        c.close()
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def check_after_brace(self):
        c = self.client
        c.command("/alias linner {local x 7;echo inner=[$x][$t]}")
        c.command("/alias louter {local x 5;linner;echo outer=[$x][$t]}")
        c.command("/eval louter;echo after=[$x][$t]")
        c.wait_output("brace")
        self.assertIn(b"Unmatched {", c.output)
        self.assertIn(b"inner=[7][LINNER]", c.output)
        self.assertIn(b"outer=[5][LOUTER]", c.output)
        self.assertIn(b"after=[][]", c.output)

    def test_top_level_brace(self):
        # With input expansion enabled the top-level parser owns a frame.
        self.client.command("/set INPUT_ALIASES ON")
        self.client.command("{echo hi")
        self.client.command("/set INPUT_ALIASES OFF")
        self.check_after_brace()

    def test_eval_brace(self):
        # EVAL shares the caller's frame.
        self.client.command("/eval {echo hi")
        self.check_after_brace()

    def check_switch(self, switch, error):
        c = self.client
        c.command("/alias lcase {local x 5;" + switch + ";echo inside=[$x][$t]}")
        # Check in the same EVAL. A new input line would pop the leaked frame.
        c.command("/eval lcase;echo after=[$x][$t]")
        c.wait_output("switch")
        self.assertIn(error, c.output)
        self.assertIn(b"inside=[5][LCASE]", c.output)
        self.assertIn(b"after=[][]", c.output)

    def test_unmatched_case_label(self):
        self.check_switch("switch (a) {(b {echo no}}",
                          b"SWITCH: Case label not found where expected")

    def test_duplicate_default(self):
        self.check_switch("switch (x) {(default) {echo 1} (default) {echo 2}}",
                          b'SWITCH: No more than one "default" case')


if __name__ == "__main__":
    unittest.main(verbosity=2)
