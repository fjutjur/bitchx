#!/usr/bin/env python3
"""Ban masks made from what the server says about a user.

Usage: python3 tests/ban_masks.py /absolute/path/to/BitchX
Loopback server only.  Nick, user and host are as long as the server likes
and may hold any byte but NUL, CR and LF.  A ban mask made from them is
sent whole or not at all: a mask cut to fit a buffer or a protocol line
is a different mask (cut before the host, it bans the user everywhere),
and a comma, a control character or a wildcard from the server changes
what the mask says.  Whatever is refused, the user is told.
"""
import re
import unittest

from network_regression import Client  # consumes the binary path

# The longest line the client sends; send_to_server() cuts the rest.
MAX_LINE = 510
UNUSABLE = b"cannot be used in a ban mask"
TOO_LONG = b"too long for a ban mask"
NO_FIT = b"does not fit in a MODE line"
DROPPED = b"Dropped a MODE line for #c"
LONG_DOMAIN = "a." + "d" * 300 + ".com"
# (nick, user, host): every one of these must be refused by every ban type.
HOSTILE = [
    ("cu", "a,b", "h.example.com"),         # comma in the user
    ("ch", "i", "x,y.example.com"),         # comma in the host
    ("su", "a*", "h.example.com"),          # wildcard in the user
    ("th", "i", "h\tx.example.com"),        # control character in the host
    ("pu", "a%b", "h.example.com"),         # wildcard to the ignore code
    ("lh", "i", "h" * 900),                 # cut by cluster(), and too long
]
# Ban types that use the user as it is, or the host as it is.
LONG_FOR = {
    "user": [("lu", "u" * 600, "h.example.com")],
    "host": [("hh", "i", "a." + "d" * 600 + ".com")],
    "normal": [("hh", "i", "a." + "d" * 600 + ".com")],
}
GOOD = ("ok", "i", "h.example.com")


class BanMasks(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.step = 0
        # Replies are matched to USERHOST requests in order; the client's
        # own request from connecting comes first.
        self.assertIn(b"USERHOST bxreview", self.client.received)
        self.client.send(b":s 302 bxreview :bxreview=+x@y\r\n")
        self.barrier("own-userhost")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def barrier(self, what):
        self.step += 1
        self.client.barrier(f"{what}-{self.step}")

    def join_as_op(self, members):
        """Be an operator of #c with members, a list of (nick, user, host)."""
        c = self.client
        c.send(b":bxreview!x@y JOIN #c\r\n")
        for nick, user, host in members:
            c.send(f":{nick}!{user}@{host} JOIN #c\r\n".encode())
        # The automatic bans want to see the operator status in WHO.
        c.send(b":s MODE #c +o bxreview\r\n"
               b":s 352 bxreview #c x y s bxreview H@ :0 review\r\n"
               b":s 315 bxreview #c :End of WHO\r\n")
        self.barrier("joined")

    def sent(self, commands, server_lines=b""):
        """Run commands; return (lines sent, output) for them."""
        c = self.client
        mark, out = len(c.received), len(c.output)
        for command in commands:
            c.command(command)
        if server_lines:
            self.barrier("commanded")
            c.send(server_lines)
        self.barrier("sent")
        lines = [line for line in c.received[mark:]
                 if not line.startswith((b"PING ", b"PONG "))]
        for line in lines:
            self.assertLessEqual(len(line), MAX_LINE, line)
        return lines, bytes(c.output[out:])

    def assert_whole(self, lines, masks):
        """Each MODE line holds only masks from masks; all of them appear."""
        found = []
        for line in lines:
            if line.startswith(b"MODE #c"):
                words = line.split()
                found.extend(w for w in words[3:] if b"!" in w)
        self.assertEqual(sorted(found), sorted(m.encode() for m in masks), lines)

    def test_every_ban_type_refuses_hostile_parts(self):
        c = self.client
        members = HOSTILE + [GOOD] + [m for ms in LONG_FOR.values() for m in ms]
        self.join_as_op(members)
        good = {"normal": "ok!*i@h.example.com", "better": "*!*i@*.example.com",
                "host": "*!*@h.example.com", "domain": "*!*@*.com",
                "user": "*!i@*.example.com", "screw": None}
        for bantype, mask in good.items():
            with self.subTest(bantype=bantype):
                c.command(f"/bantype {bantype}")
                bad = HOSTILE + LONG_FOR.get(bantype, [])
                lines, output = self.sent([f"/ban {nick}" for nick, _, _ in bad + [GOOD]])
                modes = [line for line in lines if line.startswith(b"MODE #c")]
                # Only the good member is banned, with the whole mask.
                self.assertEqual(len(modes), 1, modes)
                self.assertTrue(modes[0].startswith(b"MODE #c -o+b ok "), modes)
                if mask:
                    self.assertEqual(modes[0].split()[-1], mask.encode())
                refused = output.count(UNUSABLE) + output.count(TOO_LONG)
                self.assertEqual(refused, len(bad), output[-2000:])

    def test_ban_mode_line_must_fit(self):
        # A mask that fits its buffer can still make the MODE line too
        # long, here with a long nick; the server code would cut it.
        nick = "n" * 250
        self.join_as_op([(nick, "i", "a." + "d" * 240 + ".com")])
        self.client.command("/bantype normal")
        lines, output = self.sent([f"/ban {nick}"])
        self.assertEqual([l for l in lines if l.startswith(b"MODE")], [])
        self.assertIn(NO_FIT, output)

    def test_mass_ban(self):
        # Long, valid hosts: more of their masks than fit in one line.
        long_ok = [(f"v{n}", "i", f"x.{n}{'d' * 100}.com") for n in range(6)]
        self.join_as_op(HOSTILE + [("lu", "u" * 600, "h.example.com")] + long_ok)
        lines, output = self.sent(["/mb"])
        masks = [f"*!*i@*.{n}{'d' * 100}.com" for n in range(6)]
        self.assertEqual(len([l for l in lines if l.startswith(b"MODE #c +")]), 2, lines)
        self.assert_whole(lines, masks)
        refused = output.count(UNUSABLE) + output.count(TOO_LONG)
        self.assertEqual(refused, len(HOSTILE) + 1, output[-2000:])

    def test_kickban_with_a_long_reason(self):
        # The kick and the ban went out as one line, cut in the ban mask.
        self.join_as_op([GOOD, ("cu", "a,b", "h.example.com")])
        for command in ("kb", "bk"):
            with self.subTest(command=command):
                lines, output = self.sent([f"/{command} ok " + "r" * 470])
                self.assert_whole(lines, ["*!*i@*.example.com"])
                self.assertEqual(len([l for l in lines if l.startswith(b"KICK #c ok :r")]), 1)
        # Without a usable mask the kick still goes, the ban does not.
        lines, output = self.sent(["/kb cu go away"])
        self.assert_whole(lines, [])
        self.assertEqual([l for l in lines if l.startswith(b"KICK")], [b"KICK #c cu :go away"])
        self.assertIn(UNUSABLE, output)

    def test_ban_from_userhost_reply(self):
        c = self.client
        self.join_as_op([])
        for user, host, mask in (("i", "h.example.com", "*!*i@*.example.com"),
                                 ("a,b", "h.example.com", None),
                                 ("i", "h" * 400, None),
                                 ("i", "x?.example.com", None)):
            with self.subTest(user=user, host=host[:20]):
                lines, output = self.sent(
                    ["/ban away"], f":s 302 x :away=+{user}@{host}\r\n".encode())
                self.assert_whole(lines, [mask] if mask else [])
                if not mask:
                    self.assertTrue(UNUSABLE in output or TOO_LONG in output, output)

    def test_unban_sends_no_cut_mask(self):
        c = self.client
        self.join_as_op([])
        bans = [f"*!*i@{n}{'b' * 180}.example.com" for n in range(4)]
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned")
        # Four bans in one line would be cut: the line is dropped instead.
        lines, output = self.sent(["/unban *"])
        self.assert_whole(lines, [])
        self.assertIn(DROPPED, output)
        # One per line fits.
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned-again")
        c.command("/set NUM_BANMODES 1")
        lines, output = self.sent(["/unban *"])
        self.assert_whole(lines, bans)
        # /unban <nick> finds the bans that match the user's address.
        c.command("/set NUM_BANMODES 4")
        bans = [f"*!*@*{'b' * 180}*{n}*" for n in range(4)]
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned-by-pattern")
        lines, output = self.sent(["/unban v"], f":s 302 x :v=+i@{'b' * 180}0123\r\n".encode())
        self.assert_whole(lines, [])
        self.assertIn(DROPPED, output)
        c.command("/set NUM_BANMODES 2")
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned-by-pattern-again")
        lines, output = self.sent(["/unban v"], f":s 302 x :v=+i@{'b' * 180}0123\r\n".encode())
        self.assert_whole(lines, bans)

    def test_auto_bans(self):
        c = self.client
        c.command("/set PROTECT_CHANNELS #c")
        c.command("/set LAMEIDENT ON")
        self.join_as_op([])
        c.command("/cset #c ANNOY_KICK ON")
        c.command("/cset #c LAMEIDENT ON")
        self.barrier("protecting")
        for user, host, mask in (("i", "h.example.com", "*!*i@*.example.com"),
                                 ("a,b", "h.example.com", None),
                                 ("i", "x,y.example.com", None),
                                 ("i", "h" * 400, None)):
            with self.subTest(path="zmodem", user=user, host=host[:20]):
                lines, output = self.sent([], f":z!{user}@{host} JOIN #c\r\n"
                                              f":z!{user}@{host} PRIVMSG #c :0000027fed\r\n"
                                              f":z!{user}@{host} PART #c\r\n".encode())
                self.assert_whole(lines, [mask] if mask else [])
                self.assertEqual(len([l for l in lines if l.startswith(b"KICK #c z ")]), 1)
        for host, mask in (("h.example.com", "*!*@*.example.com"),
                           ("x,y.example.com", None), ("h" * 400, None)):
            with self.subTest(path="lame ident", host=host[:20]):
                lines, output = self.sent([], f":l!i\x02d@{host} JOIN #c\r\n"
                                              f":l!i\x02d@{host} PART #c\r\n".encode())
                self.assert_whole(lines, [mask] if mask else [])
                self.assertEqual(len([l for l in lines if l.startswith(b"KICK #c l ")]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
