#!/usr/bin/env python3
"""Internal timers that carry an allocated argument to their callback.

Usage: python3 tests/timer_callback_args.py /absolute/path/to/BitchX
The timer list keeps the pointer it is given and the callback frees it, so
each timer needs an argument of its own.  /ADDIDLE freed the channel name
it had just handed to its timer, and one string was used for the delayed
checks of all listed users on a channel.  An ASan build stops at the first
such read; other builds are held to what the timers send.
"""
import re
import time
import unittest

from network_regression import Client  # consumes the binary path


def joined(members):
    """The client as an operator of #c with members, synched but for the
    end of the ban list."""
    return (b":bxreview!x@y JOIN #c\r\n"
            + b"".join(b":%s!u@%s.example JOIN #c\r\n" % (nick, nick) for nick in members)
            + b":s MODE #c +o bxreview\r\n"
            b":s 353 bxreview = #c :@bxreview\r\n:s 366 bxreview #c :End\r\n"
            b":s 352 bxreview #c x y s bxreview H@ :0 review\r\n"
            b":s 315 bxreview #c :End of WHO\r\n"
            b":s 324 bxreview #c +nt\r\n:s 349 bxreview #c :End\r\n")


SYNCHED = b":s 368 bxreview #c :End\r\n"
# Of different lengths, so that the second check does not fit in the
# allocation of the first.
LISTED = (b"al", b"bernadette-with-a-long-nick")


class TimerArguments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The delayed checks take a fixed 3 seconds.  They are started
        # here, on a client of their own, and the other tests run
        # meanwhile.
        cls.checked = c = Client()
        cls.addClassCleanup(c.close)
        c.command("/set AOP ON")
        for nick in LISTED:
            c.command(f"/adduser *!u@{nick.decode()}.example #c OPS,I_OPS")
        c.barrier("listed")
        c.send(joined(LISTED))
        c.barrier("joined")
        # Joining gave each user +o at once.  Only a user with four or more
        # deops or reops behind them is checked again after the sync.
        for nick in LISTED:
            c.command(f"/eval echo $NICK({nick.decode()})->SENT_REOP[0]"
                      f" $NICK({nick.decode()})->SENT_DEOP[4]")
        c.barrier("prepared")
        cls.before = len(c.received)
        c.send(SYNCHED)
        c.barrier("synched")
        cls.early = c.received[cls.before:]

    def finish(self, c):
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def start(self):
        c = Client()
        self.addCleanup(c.close)
        return c

    def test_addidle_on_a_channel_not_joined(self):
        c = self.start()
        c.command("/addidle #notjoined 1200")
        c.barrier("added")
        self.assertIn(b"Idle checking turned On for #notjoined 20 mins", c.output)
        c.command("/unidle #notjoined")
        c.barrier("removed")
        self.assertIn(b"Idle checking turned Off for #notjoined", c.output)
        self.finish(c)

    def check_idle_timers(self, c, checks, unbans=0):
        # A rearmed check and the 60-second unbans are both called idle-kick.
        seen = len(c.output)
        c.command("/timer")
        c.barrier("timers")
        left = [float(seconds) for seconds in
                re.findall(rb"([\d.]+) +\d+ +\(internal callback\) idle-", c.output[seen:])]
        self.assertEqual(sum(seconds < 10 for seconds in left), checks, left)
        self.assertEqual(len(left), checks + unbans, left)

    def test_addidle_checks_each_channel(self):
        c = self.start()
        channel = joined([]) + SYNCHED
        c.send(channel + channel.replace(b"#c", b"#other"))
        c.barrier("joined")
        c.command("/set IDLE_CHECK 1")
        c.command("/addidle #c 600")
        c.command("/addidle #other 600")
        self.check_idle_timers(c, checks=2)
        self.finish(c)

    def test_addidle_keeps_one_timer_and_stops(self):
        c = self.start()
        c.send(joined([b"idler"]) + SYNCHED)
        c.barrier("joined")
        c.command("/set IDLE_CHECK 1")
        c.command("/eval echo $NICK(idler)->IDLE_TIME[1]")
        c.command("/addidle #c 1")
        c.command("/addidle #c 900")
        c.command("/addidle #C 1200")
        c.command("/eval echo LIMIT $CHANNEL(#c)->MAXIDLE")
        with self.subTest("repeated ADDIDLE"):
            self.check_idle_timers(c, checks=1)
        self.assertIn(b"Idle checking turned On for #c 10 mins", c.output)
        self.assertIn(b"LIMIT 1200", c.output)

        c.command("/unidle #c")
        c.command("/addidle #c 600")
        with self.subTest("reenabled before the check"):
            self.check_idle_timers(c, checks=1)

        # Leave the user on the channel. Each check must send just one pair.
        before = len(c.received)
        for interval in (1, 2):
            c.wait_wire(lambda line: line.lower().startswith(b"kick #c idler :"))
            with self.subTest(interval=interval):
                self.check_idle_timers(c, checks=1, unbans=interval)
            with self.subTest(wire=interval):
                self.assertEqual([line.split()[0] for line in c.received[before:]
                                  if line.lower().startswith((b"mode #c +b ", b"kick #c "))],
                                 [b"MODE", b"KICK"] * interval)

        c.command("/unidle #c")
        # A timer queued for the same interval runs after the pending check.
        c.command("/timer 1 quote PING :stopped")
        c.wait_wire(lambda line: line == b"PING :stopped")
        self.check_idle_timers(c, checks=0, unbans=2)
        self.finish(c)

    def test_delayed_check_of_two_listed_users(self):
        c = self.checked
        missing = {b"MODE #c +o " + nick for nick in LISTED}
        self.assertFalse(missing & set(self.early), "checked before the delay")
        end = time.monotonic() + 8
        while missing - set(c.received[self.before:]):
            if c.process.poll() is not None or time.monotonic() >= end:
                break
            time.sleep(0.05)
        # An ASan report takes a moment to follow the read it is about.
        if c.process.poll() is None:
            c.barrier("checked")
        self.assertFalse(missing - set(c.received[self.before:]), c.output[-3000:])
        self.finish(c)


if __name__ == "__main__":
    unittest.main(verbosity=2)
