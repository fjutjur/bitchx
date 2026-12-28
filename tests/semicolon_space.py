#!/usr/bin/env python3
"""Spaces and tabs after /EVAL separators must not turn commands into chat."""
import unittest

from network_regression import ClientTest


class SemicolonSpace(ClientTest):
    def test_statement_separators(self):
        c = self.client
        c.command("/join #test")
        c.wait_wire(lambda line: line.startswith(b"JOIN #test"))
        c.send(b":bxreview!guest@h JOIN :#test\r\n"
               b":test.local 353 bxreview = #test :bxreview\r\n"
               b":test.local 366 bxreview #test :End of names\r\n")
        c.barrier("joined")

        start = len(c.output)
        c.command("/eval echo one; echo two")
        c.command("/eval echo three;\techo four;   echo five")
        c.command("/eval echo six;   ")
        c.command(r"/eval echo seven\; still seven")
        c.command("/echo typed; echo literal")
        c.barrier("echoes")

        self.assertEqual([line for line in c.received
                          if line.startswith(b"PRIVMSG ")], [])
        lines = c.output[start:].splitlines()
        for expected in (b"one", b"two", b"three", b"four", b"five", b"six",
                         b"seven; still seven", b"typed; echo literal"):
            self.assertIn(expected, lines)

        c.command("/eval  hello channel")
        c.barrier("initial-space")
        self.assertEqual([line for line in c.received
                          if line.startswith(b"PRIVMSG ")],
                         [b"PRIVMSG #test :hello channel"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
