#!/usr/bin/env python3
"""Ban, kick and ignore masks made from what the server says about a user.

Usage: python3 tests/ban_masks.py /absolute/path/to/BitchX
Loopback server only.  Nick, user and host are as long as the server likes
and may hold any byte but NUL, CR and LF.  A ban mask made from them is
sent whole or not at all: a mask cut to fit a buffer or a protocol line
is a different mask (cut before the host, it bans the user everywhere),
and a comma, a control character or a wildcard from the server changes
what the mask says.  A nick that is not one whole nick is not kicked
("KICK #c alice,bob" kicks two users), and an ignore is not made from a
user@host such as "*@*".  Whatever is refused, the user is told.

Every MODE line the client sends is parsed: its signs and mode letters
must match its arguments, it may hold no more changes than the
NUM_*MODES setting allows, and it may not be longer than the 510 bytes
the server code sends whole.
"""
import errno
import fcntl
import os
import pty
import queue
import re
import select
import socket
import struct
import subprocess
import tempfile
import termios
import threading
import time
import unittest

import network_regression
from network_regression import Client  # consumes the binary path
from checkpass_ctcp import SavedClient
from compat import resident_kb, utf8_locale

# The longest line the client sends; send_to_server() cuts the rest.
MAX_LINE = 510
UNUSABLE = b"cannot be used in a ban mask"
TOO_LONG = b"too long for a ban mask"
NO_FIT = b"does not fit in a MODE line"
NOT_KICKED = b"cannot be used in a KICK"
DROPPED_CHANGE = b"Dropped a MODE change or KICK for #c"
NOT_IGNORED = b"cannot be used in an ignore mask"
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
# Modes that take an argument; "l" takes one only when set.
WITH_ARG = set(b"beIkovh")


def changes(line):
    """The (sign, mode, argument) changes of a MODE line, checking that
    its signs, modes and arguments agree."""
    words = line.split(b" ")
    assert words[0] == b"MODE" and len(words) >= 3, line
    if words[2:] == [b"b"]:  # Ban list query, no changes.
        return []
    args, found, sign = words[3:], [], None
    # A mode string alone may be written as the trailing ":+nt".
    modes = words[2][1:] if words[2][:1] == b":" and not args else words[2]
    for mode in modes:
        if mode in b"+-":
            sign = bytes([mode])
            continue
        assert sign, ("mode without a sign", line)
        if mode in WITH_ARG or (mode == ord("l") and sign == b"+"):
            assert args, ("mode without its argument", line)
            found.append((sign, bytes([mode]), args.pop(0)))
    assert not args, ("arguments without a mode", line)
    assert all(arg for _, _, arg in found), ("empty argument", line)
    return found


class Fixture:
    def setup(self, client):
        self.client = client
        self.addCleanup(self.finish)
        self.step = 0

    def finish(self):
        c = self.client
        if getattr(c, "finished", False):
            return
        c.finished = True
        if c.process.poll() is None:
            c.command("/quit regression complete")
        try:
            c.process.wait(timeout=5)
        finally:
            c.close()
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def barrier(self, what):
        self.step += 1
        self.client.barrier(f"{what}-{self.step}")

    def join_as_op(self, members, channel="#c", listed=b""):
        """Be an operator of channel with members, (nick, user, host),
        and the NAMES and WHO replies in listed."""
        c = self.client
        c.send(f":bxreview!x@y JOIN {channel}\r\n".encode() + listed)
        for nick, user, host in members:
            c.send(f":{nick}!{user}@{host} JOIN {channel}\r\n".encode())
        # The automatic bans want to see the operator status in WHO.
        c.send(f":s MODE {channel} +o bxreview\r\n"
               f":s 352 bxreview {channel} x y s bxreview H@ :0 review\r\n"
               f":s 315 bxreview {channel} :End of WHO\r\n".encode())
        self.barrier("joined")

    def sent(self, commands, server_lines=b"", max_changes=None):
        """Run commands; return (lines sent, output) for them.  Every MODE
        line is checked, and kept in self.changes."""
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
        self.changes = []
        for line in lines:
            self.assertLessEqual(len(line), MAX_LINE, line)
            if line.startswith(b"MODE "):
                found = changes(line)
                if max_changes:
                    self.assertLessEqual(len([f for f in found if f[1] in b"be"]),
                                         max_changes, line)
                self.changes.extend(found)
        return lines, bytes(c.output[out:])

    def assert_bans(self, expected, sign=b"+", mode=b"b"):
        """The ban changes sent are exactly expected (masks)."""
        found = sorted(arg for s, m, arg in self.changes if m in b"be")
        self.assertEqual(found, sorted(m.encode() for m in expected), self.changes)
        for s, m, arg in self.changes:
            if m in b"be":
                self.assertEqual((s, m), (sign, mode), self.changes)

    @staticmethod
    def kicks(lines):
        return [l.split(b" ")[2] for l in lines if l.startswith(b"KICK ")]


class BanStat(Fixture, unittest.TestCase):
    def test_banstat_without_bans(self):
        self.setup(Client())
        for command in ("/banstat", "/banstat *!*@*"):
            lines, output = self.sent([command])
            self.assertEqual(lines, [])
            self.assertIn(b"You're not on a channel!", output)

        self.join_as_op([])
        lines, output = self.sent(["/banstat #c *!*@*"])
        self.assertEqual(lines, [])
        self.assertIn(b"No bans on #c", output)
        lines, _ = self.sent(["/banstat #other *!*@*"])
        self.assertEqual(lines, [b"MODE #other b"])

    def test_banstat_releases_arguments(self):
        self.setup(Client(measure_rss=True))
        self.join_as_op([])
        mask = "*!*@" + "x" * 496

        def repeat(count):
            lines, output = self.sent([f"/repeat {count} banstat #c {mask}"])
            self.assertEqual(lines, [])
            self.assertEqual(output.count(b"No bans on #c"), count)

        repeat(6000)  # Fill the default 5120-line scrollback and lastlog.
        pid = self.client.process.pid
        before = resident_kb(pid)
        repeat(24000)  # Retaining the masks alone would cost over 11 MiB.
        growth = resident_kb(pid) - before
        self.assertLess(growth, 2 * 1024, f"/banstat grew RSS by {growth} KiB")


class BanMasks(Fixture, unittest.TestCase):
    def setUp(self):
        self.setup(Client())
        # Replies are matched to USERHOST requests in order; the client's
        # own request from connecting comes first.
        self.assertIn(b"USERHOST bxreview", self.client.received)
        self.client.send(b":s 302 bxreview :bxreview=+x@y\r\n")
        self.barrier("own-userhost")

    def test_mode_line_parser(self):
        # The checks above must catch a line whose modes and masks
        # disagree, as one with two masks and one "b".
        for bad in (b"MODE #c +b *!*@a *!*@b", b"MODE #c +bb *!*@a",
                    b"MODE #c b *!*@a"):
            with self.subTest(line=bad):
                self.assertRaises(AssertionError, changes, bad)
        self.assertEqual(changes(b"MODE #c --b-e x y"),
                         [(b"-", b"b", b"x"), (b"-", b"e", b"y")])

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
                self.assertEqual(self.changes[0], (b"-", b"o", b"ok"))
                if mask:
                    self.assertEqual(self.changes[1], (b"+", b"b", mask.encode()))
                refused = output.count(UNUSABLE) + output.count(TOO_LONG)
                self.assertEqual(refused, len(bad), output[-2000:])

    def test_ban_mode_line_must_fit(self):
        # A mask that fits its buffer can still make the MODE line too
        # long, here with a long nick; the server code would cut it.
        nick = "n" * 60
        self.join_as_op([(nick, "i", "a." + "d" * 400 + ".com")])
        self.client.command("/bantype normal")
        lines, output = self.sent([f"/ban {nick}"])
        self.assertEqual([l for l in lines if l.startswith(b"MODE")], [])
        self.assertIn(NO_FIT, output)

    def test_mass_ban(self):
        # Long, valid hosts: more of their masks than fit in one line.
        long_ok = [(f"v{n}", "i", f"x.{n}{'d' * 100}.com") for n in range(6)]
        self.join_as_op(HOSTILE + [("lu", "u" * 600, "h.example.com")] + long_ok)
        lines, output = self.sent(["/mb"], max_changes=4)
        self.assertEqual(len([l for l in lines if l.startswith(b"MODE #c +")]), 2, lines)
        self.assert_bans([f"*!*i@*.{n}{'d' * 100}.com" for n in range(6)])
        refused = output.count(UNUSABLE) + output.count(TOO_LONG)
        self.assertEqual(refused, len(HOSTILE) + 1, output[-2000:])

    def test_mass_ban_keeps_to_num_banmodes(self):
        self.join_as_op([(f"s{n}", "i", f"h.example{n}.org") for n in range(9)])
        for limit in (4, 1, 3):
            with self.subTest(limit=limit):
                self.client.command(f"/set NUM_BANMODES {limit}")
                lines, output = self.sent(["/mb"], max_changes=limit)
                self.assert_bans([f"*!*i@*.example{n}.org" for n in range(9)])
                self.assertEqual(len(lines), -(-9 // limit), lines)

    def test_kickban_with_a_long_reason(self):
        # The kick and the ban went out as one line, cut in the ban mask.
        # The parser drops a JOIN from a nick with a comma; NAMES and WHO
        # can still list one.
        self.join_as_op([GOOD, ("cu", "a,b", "h.example.com")], listed=
                        b":s 353 bxreview = #c :alice,bob\r\n:s 366 bxreview #c :End\r\n"
                        b":s 352 bxreview #c i h.example.com s alice,bob H :0 r\r\n")
        for command in ("kb", "bk"):
            with self.subTest(command=command):
                lines, output = self.sent([f"/{command} ok " + "r" * 470])
                self.assert_bans(["*!*i@*.example.com"])
                self.assertEqual(self.kicks(lines), [b"ok"])
        # Without a usable mask the kick still goes, the ban does not.
        lines, output = self.sent(["/kb cu go away"])
        self.assert_bans([])
        self.assertEqual([l for l in lines if l.startswith(b"KICK")], [b"KICK #c cu :go away"])
        self.assertIn(UNUSABLE, output)
        # A nick that is a list of nicks is neither kicked nor banned.
        lines, output = self.sent(["/kb *bob go away"])
        self.assertEqual([l for l in lines if l.startswith((b"KICK", b"MODE"))], [])
        self.assertIn(NOT_KICKED, output)

    def test_ban_from_userhost_reply(self):
        self.join_as_op([])
        for user, host, mask in (("i", "h.example.com", "*!*i@*.example.com"),
                                 ("a,b", "h.example.com", None),
                                 ("i", "h" * 400, None),
                                 ("i", "x?.example.com", None)):
            with self.subTest(user=user, host=host[:20]):
                lines, output = self.sent(
                    ["/ban away"], f":s 302 x :away=+{user}@{host}\r\n".encode())
                self.assert_bans([mask] if mask else [])
                if not mask:
                    self.assertTrue(UNUSABLE in output or TOO_LONG in output, output)

    def test_unban_splits_and_retries(self):
        c = self.client
        self.join_as_op([])
        bans = [f"*!*i@{n}{'b' * 180}.example.com" for n in range(4)]
        huge = "*!*@" + "z" * 500
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans + [huge]))
        self.barrier("banned")
        # Four of these do not fit one line: they go out in several.
        # The one that does not fit even alone is refused, and stays
        # on the list to be tried again: it is still on the server.
        for attempt in range(2):
            lines, output = self.sent(["/unban *"], max_changes=4)
            self.assert_bans(bans if attempt == 0 else [], b"-")
            self.assertEqual(output.count(DROPPED_CHANGE), 1, output[-1500:])
        # /unban <nick> finds the bans that match the user's address.
        bans = [f"*!*@*{'c' * 180}*{n}*" for n in range(4)]
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned-by-pattern")
        lines, output = self.sent(["/unban v"], f":s 302 x :v=+i@{'c' * 180}0123\r\n".encode(),
                                  max_changes=4)
        self.assert_bans(bans, b"-")

    def test_send_hook_during_a_batch(self):
        # A SEND_TO_SERVER hook runs commands while the batched MODE
        # lines are sent; /op adds to the batch and flushes it.
        c = self.client
        self.join_as_op([("v", "i", "h.example.com")])
        bans = [f"*!*@b{n}.example.com" for n in range(4)]
        c.send(b"".join(f":s MODE #c +b {ban}\r\n".encode() for ban in bans))
        self.barrier("banned")
        c.command("/set NUM_BANMODES 1")
        c.command("/on -send_to_server * {if (!hooked) {@hooked=1;op v}}")
        lines, output = self.sent(["/unban *"])
        self.assertEqual([l for l in lines if l.startswith(b"MODE")],
                         # The hook runs before the line it is called for.
                         [b"MODE #c +o v"]
                         + [b"MODE #c -b " + b.encode() for b in bans])

    def test_auto_bans(self):
        c = self.client
        c.command("/set PROTECT_CHANNELS #c")
        c.command("/set LAMEIDENT ON")
        self.join_as_op([])
        c.command("/cset #c ANNOY_KICK ON")
        c.command("/cset #c LAMEIDENT ON")
        self.barrier("protecting")
        for nick, user, host, mask in (
                ("z", "i", "h.example.com", "*!*i@*.example.com"),
                ("z", "a,b", "h.example.com", None),
                ("z", "i", "x,y.example.com", None),
                ("z", "i", "h" * 400, None),
                ("y*z", "i", "h.example.com", None)):
            with self.subTest(path="zmodem", nick=nick, user=user, host=host[:20]):
                lines, output = self.sent([], f":{nick}!{user}@{host} JOIN #c\r\n"
                                              f":{nick}!{user}@{host} PRIVMSG #c :0000027fed\r\n"
                                              f":{nick}!{user}@{host} PART #c\r\n".encode())
                self.assert_bans([mask] if mask else [])
                self.assertEqual(self.kicks(lines), [nick.encode()] if nick == "z" else [])
                if nick != "z":
                    self.assertIn(NOT_KICKED, output)
        for nick, host, mask in (("l", "h.example.com", "*!*@*.example.com"),
                                 ("l", "x,y.example.com", None), ("l", "h" * 400, None),
                                 ("k*l", "h.example.com", None)):
            with self.subTest(path="lame ident", nick=nick, host=host[:20]):
                lines, output = self.sent([], f":{nick}!i\x02d@{host} JOIN #c\r\n"
                                              f":{nick}!i\x02d@{host} PART #c\r\n".encode())
                self.assert_bans([mask] if mask else [])
                self.assertEqual(self.kicks(lines), [nick.encode()] if nick == "l" else [])
                if nick != "l":
                    self.assertIn(NOT_KICKED, output)

    def test_ctcp_flood(self):
        c = self.client
        for setting in ("FLOOD_PROTECTION ON", "CTCP_FLOOD_PROTECTION ON",
                        "CTCP_FLOOD_AFTER 2", "CTCP_FLOOD_RATE 100",
                        "IGNORE_TIME 600", "FLOOD_KICK ON", "NO_CTCP_FLOOD OFF"):
            c.command(f"/set {setting}")
        # (The parser drops a PRIVMSG from a nick with a comma.)
        self.join_as_op([("f", "u", "h.example.com"), ("g", "*", "*"),
                         ("w", "u", "x,y.example.com")])
        for nick, user, host, mask, ignore in (
                ("f", "u", "h.example.com", "*!*u@*.example.com", "*!*u@h.example.com"),
                ("g", "*", "*", None, None),
                ("w", "u", "x,y.example.com", None, None)):
            with self.subTest(nick=nick):
                flood = f":{nick}!{user}@{host} PRIVMSG #c :\x01VERSION\x01\r\n" * 6
                lines, output = self.sent([], flood.encode())
                self.assert_bans([mask] if mask else [])
                self.assertEqual(self.kicks(lines), [nick.encode()])
                c.command("/eval echo $toupper(igmask) <$igmask(*)>")
                self.barrier("listed")
                found = re.findall(rb"IGMASK <([^>]*)>", bytes(c.output))[-1]
                if ignore:
                    self.assertEqual(found, ignore.encode())
                    c.command("/eval ignore $igmask(*) none")
                else:
                    self.assertEqual(found, b"")
                    self.assertIn(NOT_IGNORED, output)

    def test_users_kick_with_long_nicks(self):
        # Both nicks went into a 2049-byte buffer before its length check.
        self.join_as_op([("a" * 400, "u", "h"), ("z" * 1800, "u", "h"), ("k1", "u", "h")])
        self.client.command("/set NUM_KICKS 4")
        lines, output = self.sent(["/user -kick -sort nick #c"])
        self.assertEqual(self.kicks(lines), [b"k1"])

    def test_users_with_long_nick_and_host(self):
        # nick!host went into a 2049-byte buffer before any check.
        c = self.client
        self.join_as_op([("x", "u", "h" * 1000), ("k1", "u", "h")])
        c.send(b":x NICK :" + b"n" * 1500 + b"\r\n")
        self.barrier("renamed")
        for flag in ("-kick", "-msg", "-notice"):
            with self.subTest(flag=flag):
                lines, output = self.sent([f"/user {flag} #c hello"])
                targets = [l.split(b" ")[2 if flag == "-kick" else 1] for l in lines]
                self.assertEqual(targets, [b"k1"] if flag == "-kick" else [b"bxreview,k1"])

    def test_kick_target_lists_are_never_cut(self):
        # Batched targets were sent once past a limit that assumed short
        # nicks; with the next 64-byte nick the line went past 510 bytes.
        c = self.client
        nicks = [chr(ord("a") + n) * 64 for n in range(6)] + ["y" * 59, "z" * 64]
        self.join_as_op([(n, "u", "evil.example") for n in nicks])
        for command in ("/set NUM_KICKS 8", "/mk *!*@evil.example", "/user -kick -sort nick #c"):
            with self.subTest(command=command):
                lines, output = self.sent([command])
                if command.startswith("/set"):
                    continue
                kicked = b",".join(self.kicks(lines)).split(b",")
                self.assertEqual(sorted(kicked), sorted(n.encode() for n in nicks), lines)
                self.join_as_op([(n, "u", "evil.example") for n in nicks])

    def test_other_kicks_skip_a_comma_nick(self):
        names = (b":s 353 bxreview = #c :alice,bob\r\n:s 366 bxreview #c :End\r\n"
                 b":s 352 bxreview #c u evil.example s alice,bob H :0 r\r\n")
        self.join_as_op([("plain", "u", "evil.example")], listed=names)
        for command in ("/lk", "/mknu", "/mkb *!*@evil.example"):
            with self.subTest(command=command):
                lines, output = self.sent([command])
                kicked = b",".join(self.kicks(lines)).split(b",")
                self.assertIn(b"plain", kicked)
                self.assertNotIn(b"alice", kicked)
                self.join_as_op([("plain", "u", "evil.example")], listed=names)

    def test_long_nick_is_not_kicked(self):
        # Cut at 510 bytes, the KICK would name a shorter nick.
        nick = "n" * 503
        self.join_as_op([(nick, "u", "h.example.com"), (nick[:400], "u", "h.example.com")])
        lines, output = self.sent([f"/kb {nick} bye"])
        self.assertEqual([l for l in lines if l.startswith((b"KICK", b"MODE"))], [])
        self.assertIn(NOT_KICKED, output)

    def test_mk_skips_a_comma_nick(self):
        self.join_as_op([("plain", "u", "evil.example")], listed=
                        b":s 353 bxreview = #c :alice,bob\r\n:s 366 bxreview #c :End\r\n"
                        b":s 352 bxreview #c u evil.example s alice,bob H :0 r\r\n")
        lines, output = self.sent(["/mk *!*@evil.example bye"])
        kicked = b",".join(self.kicks(lines)).split(b",")
        self.assertIn(b"plain", kicked)
        self.assertNotIn(b"alice", kicked)

    def test_unban_refuses_a_mask_that_is_no_argument(self):
        # ":..." would take the rest of the line as one argument.
        c = self.client
        self.join_as_op([])
        c.send(b":s MODE #c +b ::*!*@a\r\n:s MODE #c +b z!*@b\r\n")
        self.barrier("banned")
        for attempt in range(2):
            lines, output = self.sent(["/unban *"])
            self.assert_bans(["z!*@b"] if attempt == 0 else [], b"-")
            self.assertEqual(output.count(DROPPED_CHANGE), 1, output[-1500:])

    def test_addshit_from_userhost_reply(self):
        c = self.client
        self.join_as_op([])
        long_host = ".".join(["l" * 61] * 4)
        for user, host, entry in (("u", "h.example.com", b"*u@h.example.com"),
                                  ("u", long_host, b"*u@" + long_host[:20].encode()),
                                  ("*", "*", None), ("a,b", "h.example.com", None),
                                  ("u", "h" * 450, None)):
            with self.subTest(user=user, host=host[:20]):
                lines, output = self.sent(["/addshit sh #c 1 bye"],
                                          f":s 302 x :sh=+{user}@{host}\r\n".encode())
                lines, listing = self.sent(["/shitlist"])
                if entry:
                    self.assertIn(entry, listing)
                    c.command(f"/unshit *{user}@{host} #c")
                else:
                    self.assertIn(b"cannot be used in a shitlist mask", output)
                    self.assertNotIn(b"@" + host[:20].encode(), listing)

    def test_addshit_mask_at_the_limit(self):
        # "MODE #c -o+b <64-byte nick> *!*u@<host>" is 510 bytes with a
        # host of 427: such an entry is taken and enforced; one more
        # byte and it is refused.  A list of channels is checked one
        # channel at a time, as the bans are sent.
        c = self.client
        synced = (b":s 353 bxreview = #c :@bxreview\r\n:s 366 bxreview #c :End\r\n"
                  b":s 324 bxreview #c +nt\r\n:s 368 bxreview #c :End\r\n"
                  b":s 349 bxreview #c :End\r\n")
        self.join_as_op([], listed=synced)
        channels = ",".join(f"#channel{n:02}" for n in range(20))
        for target, host, taken in (("#c", "h" * 427, True), ("#c", "g" * 428, False),
                                    (channels, "k" * 220, True)):
            nick = host[0] * 64
            with self.subTest(channels=target[:10], host=len(host)):
                lines, output = self.sent([f"/addshit sh {target} 3 bye"],
                                          f":s 302 x :sh=+u@{host}\r\n".encode())
                self.assertEqual(b"cannot be used in a shitlist mask" in output, not taken, output[-800:])
                if target == "#c":
                    lines, output = self.sent([], f":{nick}!u@{host} JOIN #c\r\n".encode())
                    mask = f"*!*u@{host}".encode()
                    self.assertEqual([c[2] for c in self.changes if c[1] == b"b"],
                                     [mask] if taken else [])

    def test_join_flood(self):
        c = self.client
        c.command("/set FLOOD_PROTECTION ON")
        self.join_as_op([])
        for nick, host, mask in (("j", "h.example.com", "*!*j@*.example.com"),
                                 ("k", "x,y.example.com", None),
                                 ("m*n", "h.example.com", None)):
            with self.subTest(nick=nick, host=host):
                who = f":{nick}!{nick}@{host}"
                c.send(f"{who} JOIN #c\r\n".encode())
                lines, output = self.sent([], f"{who} PART #c\r\n{who} JOIN #c\r\n".encode() * 6)
                self.assert_bans([mask] if mask else [])
                kicked = self.kicks(lines)
                self.assertTrue(set(kicked) <= {nick.encode()}, lines)
                if "*" in nick:
                    self.assertEqual(kicked, [])
                    self.assertIn(UNUSABLE, output)
                else:
                    self.assertTrue(kicked, lines)


class SavedLists(Fixture, unittest.TestCase):
    def test_protected_user_ban(self):
        self.setup(SavedClient(b"ADDUSER prot!*@prot.example.com * PBAN\n"))
        c = self.client
        c.op_channel(b"#c")
        c.send(b":prot!p@prot.example.com JOIN #c\r\n")
        self.barrier("protected")
        for host, mask in (("h.example.com", "*!*u@*.example.com"),
                           ("x,y.example.com", None), ("h" * 400, None)):
            with self.subTest(host=host[:20]):
                lines, output = self.sent([], f":k!u@{host} JOIN #c\r\n"
                                              f":k!u@{host} KICK #c prot :bye\r\n"
                                              f":prot!p@prot.example.com JOIN #c\r\n"
                                              f":k!u@{host} PART #c\r\n".encode())
                self.assert_bans([mask] if mask else [])

    def test_shitlist_ban_with_a_long_nick(self):
        self.setup(SavedClient(b"ADDSHIT *!*u@h.example.com #c 3 bye\n"))
        c = self.client
        c.op_channel(b"#c")
        # Joins are checked against the shitlist once the channel is synced.
        c.send(b":s MODE #c +o bxreview\r\n:s 353 bxreview = #c :@bxreview\r\n"
               b":s 366 bxreview #c :End\r\n:s 324 bxreview #c +nt\r\n"
               b":s 368 bxreview #c :End\r\n:s 349 bxreview #c :End\r\n")
        nick = "n" * 495
        lines, output = self.sent([], f":{nick}!u@h.example.com JOIN #c\r\n"
                                      f":ok!u@h.example.com JOIN #c\r\n".encode())
        # The long nick is neither banned nor kicked; "ok" is, whole.
        modes = [l for l in lines if l.startswith(b"MODE #c -o+b")]
        self.assertEqual([c[2] for c in self.changes if c[1] == b"b"], [b"*!*u@h.example.com"],
                         (lines, output[-1500:]))
        self.assertEqual(modes, [b"MODE #c -o+b ok *!*u@h.example.com"])
        self.assertEqual(self.kicks(lines), [b"ok"])

    def test_auto_shitlist(self):
        self.setup(SavedClient(b""))
        c = self.client
        c.op_channel(b"#c")
        long_user = "u" * 600
        c.send(f":s1!i@h.example.com JOIN #c\r\n:s2!{long_user}@h.example.com JOIN #c\r\n".encode())
        self.barrier("joined")
        lines, output = self.sent(["/fuck s1 bye", "/fuck s2 bye", "/shitlist"])
        # Both get the "better" ban; only the first mask fits a MODE line
        # as a shitlist entry.
        # The new shitlist entry bans s1 at once, with its own mask.
        self.assert_bans(["*!*i@*.example.com", "*!*uuuuuuuuu@*.example.com",
                          "s1!*i@h.example.com"])
        self.assertIn(b"s1!*i@h.example.com", output)
        self.assertNotIn(b"s2!*", output)
        self.assertIn(NO_FIT, output)



class PtyClient:
    """The client on a terminal, for what dumb mode cannot do: there a
    line read from stdin is always a command, and /TBAN asks a question.
    It offers what Fixture uses of network_regression.Client."""
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix="bitchx-pty-")
        self.path = home = self.temp.name
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        port = self.listener.getsockname()[1]
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("DISPLAY", "STY")}
        env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm",
                   LC_ALL=utf8_locale())
        self.process = subprocess.Popen(
            [network_regression.BINARY, "-A", "-q", "-n", "bxreview",
             f"127.0.0.1:{port}"], cwd=home, env=env, stdin=slave,
            stdout=slave, stderr=slave, start_new_session=True)
        os.close(slave)
        self.output = bytearray()
        self.received = []
        self.lines = queue.Queue()
        self.connection = None
        self.done = False
        self.waits = 0
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        try:
            self.connection, _ = self.listener.accept()
            self.connection.settimeout(0.2)
            threading.Thread(target=self._read_wire, daemon=True).start()
            self.wait_wire(lambda line: line.startswith(b"USER "))
            self.send(b":s 001 bxreview :Welcome\r\n:s 376 bxreview :End\r\n"
                      b":s 302 bxreview :bxreview=+x@y\r\n")
            self.command("/set AUTO_RECONNECT OFF")
            self.barrier("ready")
        except BaseException:
            self.close()
            raise

    def _read(self):
        while not self.done:
            if select.select([self.master], [], [], 0.1)[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    return
                if not data:
                    return
                self.output.extend(data)

    def _read_wire(self):
        pending = b""
        while True:
            try:
                data = self.connection.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                return
            pending += data
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                line = line.rstrip(b"\r")
                self.received.append(line)
                self.lines.put(line)

    def send(self, data):
        self.connection.sendall(data)

    def command(self, line):
        os.write(self.master, line.encode() + b"\r")

    def wait_wire(self, predicate, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise AssertionError(f"client exited {self.process.returncode}")
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            if predicate(line):
                return line
        raise AssertionError("missing IRC response")

    def barrier(self, marker):
        self.command("/quote PING :" + marker)
        self.wait_wire(lambda line: line == b"PING :" + marker.encode())
        self.send(b"PING :" + marker.encode() + b"\r\n")
        self.wait_wire(lambda line: line.startswith(b"PONG ") and marker.encode() in line)
        self.wait_output(marker)

    def wait_output(self, marker, timeout=8):
        # As in network_regression: another thread collects the output, so
        # what is on the wire may be ahead of it.  Upper case, as the
        # terminal shows the command too.
        self.waits += 1
        token = f"stdout-{marker}-{self.waits}-end"
        self.command(f"/eval echo $toupper({token})")
        end = time.monotonic() + timeout
        while token.upper().encode() not in self.output:
            if time.monotonic() > end:
                raise AssertionError(f"missing output after {marker!r}: "
                                     f"{bytes(self.output[-3000:])!r}")
            time.sleep(0.01)

    def close(self):
        if self.process.poll() is None:
            try:
                self.command("/quit regression complete")
                self.process.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait(timeout=5)
        self.done = True
        self.reader.join(timeout=2)
        if self.connection:
            self.connection.close()
        self.listener.close()
        os.close(self.master)
        self.temp.cleanup()


class OnTerminal(Fixture, unittest.TestCase):
    def test_tban_removes_bans_and_exemptions(self):
        self.setup(PtyClient())
        c = self.client
        self.join_as_op([])
        huge = "*!*@" + "z" * 500
        c.send(b":s MODE #c +b *!*@one.example.com\r\n"
               b":s MODE #c +b " + huge.encode() + b"\r\n"
               b":s MODE #c +e *!*@ex1.example.com\r\n"
               b":s MODE #c +e *!*@ex2.example.com\r\n")
        self.barrier("listed")
        # /TBAN numbers the bans, then the exemptions, and asks which to
        # remove.  The one too long for a MODE line is refused.
        lines, output = self.sent(["/tban", "1-2"], max_changes=4)
        self.assert_bans(["*!*@one.example.com"], b"-")
        self.assertIn(DROPPED_CHANGE, output)
        # The refused ban is still listed, as number 1; the sent one is
        # not.  Exemptions are removed with -e.
        lines, output = self.sent(["/tban", "2-3"], max_changes=4)
        self.assert_bans(["*!*@ex1.example.com", "*!*@ex2.example.com"], b"-", b"e")
        lines, output = self.sent(["/tban", "1"])
        self.assert_bans([])
        self.assertIn(DROPPED_CHANGE, output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
