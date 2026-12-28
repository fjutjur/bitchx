#!/usr/bin/env python3
"""Nick collisions and repeated masks during channel sync.  Loopback only.

Usage: python3 tests/channel_state_duplicates.py /absolute/path/to/BitchX
"""
import unittest

from network_regression import Client  # consumes binary path from argv


class ChannelStateDuplicates(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.client.send(b":bxreview!u@h JOIN :#c\r\n"
                         b":s 352 bxreview #c u h s bxreview H :0 me\r\n")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def test_nick_collision(self):
        c = self.client
        c.send(b":a!first@host JOIN #c\r\n"
               b":b!stale@host JOIN #c\r\n"
               b":a!first@host NICK B\r\n")
        c.barrier("renamed")
        c.command("/eval echo MEMBERS $CHANNEL(#c)->TOTALNICKS $onchannel(#c) $userhost(B)")
        c.wait_output("members")
        self.assertIn(b"MEMBERS 2 B bxreview first@host", c.output, c.output[-2500:])

        # A case-only NICK still updates the spelling and keeps the same user.
        c.send(b":B!first@host NICK b\r\n")
        c.barrier("recased")
        c.command("/eval echo RECASED $CHANNEL(#c)->TOTALNICKS $onchannel(#c) $userhost(b)")
        c.wait_output("members-recased")
        self.assertIn(b"RECASED 2 b bxreview first@host", c.output, c.output[-2500:])

    def test_rfc1459_nicks(self):
        c = self.client
        c.send(b":[a!u@h JOIN :#c\r\n"
               b":]b!b@h JOIN :#c\r\n"
               b":\\c!c@h JOIN :#c\r\n")
        c.barrier("joined")
        # Escape the unmatched opening brace for /eval.
        c.command(r"/eval echo LOOKUP $userhost(\{a) $onchannel(\{a #c) "
                  r"$userhost(}b) $userhost(|c)")
        c.wait_output("lookup")
        self.assertIn(b"LOOKUP u@h 1 b@h c@h", c.output.splitlines())

        # Repeated JOINs and MODE targets use the alternate spellings.
        c.send(b":{a!u@h JOIN :#c\r\n"
               b":}b!b@h JOIN :#c\r\n"
               b":|c!c@h JOIN :#c\r\n"
               b":s MODE #c +vvv {a }b |c\r\n")
        c.barrier("voiced")
        c.command("/eval echo VOICED $CHANNEL(#c)->TOTALNICKS $onchannel(#c) "
                  "$isvoice(#c {a,}b,|c)")
        c.wait_output("voices")
        self.assertIn(b"VOICED 4 bxreview [a \\c ]b 1,1,1", c.output.splitlines())

        # Rename onto the existing ]b entry and remove \c by its alias.
        c.send(b":{a!u@h NICK }b\r\n"
               b":|c!c@h PART #c\r\n")
        c.barrier("parted")
        c.command("/eval echo REMAINING $CHANNEL(#c)->TOTALNICKS $onchannel(#c) $userhost(]b)")
        c.wait_output("remaining")
        self.assertIn(b"REMAINING 2 bxreview }b u@h", c.output.splitlines())

    def test_rfc1459_channel_and_userhost(self):
        c = self.client
        # Change only the channel for one rejoin and only the userhost
        # for the other. Both should recover the cached WHOWAS entry.
        c.send(b":bxreview!u@h JOIN :#chan[1]\r\n"
               b":one!a@h JOIN :#chan[1]\r\n"
               b":two!b[x]@h JOIN :#chan[1]\r\n"
               b":one!a@h PART #chan[1]\r\n"
               b":two!b[x]@h PART #chan[1]\r\n"
               b":one!a@h JOIN :#chan{1}\r\n"
               b":two!b{x}@h JOIN :#chan[1]\r\n")
        c.barrier("rejoined")
        c.command("/eval echo CHANNELS $onchannel(#chan[1]) $onchannel(#chan{1})")
        c.command("/nwhowas")
        c.wait_output("channels")
        self.assertIn(b"CHANNELS one two one two", c.output.splitlines())
        self.assertIn(b"WhoWas Reglist Cache Stats: 2 hits", c.output, c.output[-2500:])

    def test_repeated_masks(self):
        c = self.client
        # The same mask can be both a ban and an exempt.  A wildcard that
        # matches another mask is also a distinct entry.
        for numeric, setter in ((367, "banop"), (348, "exemptop")):
            for mask, who, when in (("*!*@*.example", setter, 100),
                                    ("*!*@one.example", setter, 200),
                                    ("*!*@ONE.example", "later", 300)):
                c.send(f":s {numeric} bxreview #c {mask} {who} {when}\r\n".encode())
        c.barrier("listed")
        c.command("/on ^BANS * {echo BAN-ROW $*}")
        c.command("/on ^EBANS * {echo EXEMPT-ROW $*}")
        c.command("/banstat #c")
        c.wait_output("banstat")
        rows = [line for line in c.output.splitlines()
                if line.startswith((b"BAN-ROW ", b"EXEMPT-ROW "))]
        self.assertEqual(rows, [
            b"BAN-ROW 1 #c *!*@*.example banop 100",
            b"BAN-ROW 2 #c *!*@one.example banop 200",
            b"EXEMPT-ROW 1 #c *!*@*.example exemptop 100",
            b"EXEMPT-ROW 2 #c *!*@one.example exemptop 200",
        ])


if __name__ == "__main__":
    unittest.main(verbosity=2)
