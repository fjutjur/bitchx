#!/usr/bin/env python3
"""/TIMER -UPDATE on command timers and on internal ones.

Usage: python3 tests/timer_update.py /absolute/path/to/BitchX
An updated timer kept a pointer into the command line instead of a copy of
its new command, and freed it later.  An update of an internal timer gave
its C callback the command text as the argument.
"""
import re
import unittest

from network_regression import Client  # consumes the binary path


JOINED = (b":bxreview!x@y JOIN #c\r\n:peer!u@peer.example JOIN #c\r\n"
          b":s MODE #c +o bxreview\r\n"
          b":s 353 bxreview = #c :@bxreview peer\r\n:s 366 bxreview #c :End\r\n"
          b":s 352 bxreview #c x y s bxreview H@ :0 review\r\n"
          b":s 352 bxreview #c u peer.example s peer H :0 peer\r\n"
          b":s 315 bxreview #c :End of WHO\r\n"
          b":s 324 bxreview #c +nt\r\n:s 349 bxreview #c :End\r\n"
          b":s 368 bxreview #c :End\r\n")
REFUSED = b"it is an internal timer"


class TimerUpdate(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def finish(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def fired(self):
        """The next line a timer sends."""
        return self.client.wait_wire(lambda line: line.startswith(b"FIRED "))

    def timers(self, marker):
        """What /TIMER lists."""
        c = self.client
        seen = len(c.output)
        c.command("/timer")
        c.barrier(marker)
        return bytes(c.output[seen:])

    def test_new_time_and_command(self):
        c = self.client
        c.command("/timer -refnum abc 100 quote FIRED old")
        c.command("/timer -update -refnum abc 0.2 quote FIRED new command")
        # Overwrites the buffer the update was read into.
        c.command("/echo " + "x" * 200)
        self.assertEqual(self.fired(), b"FIRED new command")
        self.assertIn(b"No commands pending", self.timers("fired"))
        # Deleted before it goes off, and updated more than once.
        c.command("/timer -refnum abc 100 quote FIRED old")
        for word in ("second", "third"):
            c.command(f"/timer -update -refnum abc 90 quote FIRED {word}")
        listed = self.timers("updated")
        self.assertIn(b"quote FIRED third", listed)
        self.assertNotIn(b"FIRED second", listed)
        c.command("/timer -delete abc")
        self.assertIn(b"No commands pending", self.timers("deleted"))
        self.finish()

    def test_new_time_only(self):
        c = self.client
        # Typed with INPUT_ALIASES off, so nothing in it is expanded.
        c.command("/timer -refnum abc 100 quote FIRED [$nosuchvariable]")
        c.command("/timer -update -refnum abc 0.2")
        self.assertEqual(self.fired(), b"FIRED [$nosuchvariable]")
        # From an alias, $1 is the argument the alias was called with.
        c.command("/alias keep timer -refnum $0 100 quote FIRED [$$1]")
        c.command("/keep abc word")
        c.command("/timer -update -refnum abc 0.2")
        self.assertEqual(self.fired(), b"FIRED [word]")
        self.assertIn(b"No commands pending", self.timers("fired"))
        self.finish()

    def test_update_from_another_timer(self):
        c = self.client
        c.command("/timer -refnum abc 100 quote FIRED old")
        c.command("/timer 0.1 timer -update -refnum abc 90 quote FIRED new")
        c.command("/timer 0.2 quote FIRED after")
        self.assertEqual(self.fired(), b"FIRED after")
        self.assertIn(b"quote FIRED old", self.timers("refused"))
        self.finish()

    def test_internal_timers_refused(self):
        c = self.client
        c.send(JOINED)
        c.barrier("joined")
        c.command("/addidle #c 20")
        # The kickban leaves a timer that lifts the ban.
        c.command("/tkb peer 2")
        for name in ("idle-check", "timed-unban"):
            c.command(f"/eval timer -update -refnum $word(0 $timer({name})) 90 quote FIRED no")
            c.command(f"/eval timer -update -refnum $word(0 $timer({name})) 90")
            c.command(f"/timer -update -refnum {name} 90 quote FIRED no")
        listed = self.timers("refused")
        self.assertEqual(c.output.count(REFUSED), 6, c.output[-3000:])
        for name in (b"idle-check", b"timed-unban"):
            self.assertEqual(len(re.findall(rb"\(internal callback\) " + name, listed)), 1, listed)
        self.assertNotIn(b"FIRED", listed)
        bans = [line for line in c.received if re.match(rb"MODE #c .*\+?b ", line)]
        self.assertEqual(len(bans), 1, c.received)
        mask = bans[0].split()[-1]
        c.send(b":bxreview!x@y MODE #c +b " + mask + b"\r\n")
        # The callback still has its own argument and time.
        c.wait_wire(lambda line: line == b"MODE #c -b " + mask)
        self.finish()


if __name__ == "__main__":
    unittest.main(verbosity=2)
