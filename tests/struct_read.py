#!/usr/bin/env python3
"""Script reads of client structures: $WINDOW()->FIELD and the like.

Usage: python3 tests/struct_read.py /absolute/path/to/BitchX
Imports Client from network_regression.  Loopback only.  Reading a field,
or a whole structure, must give its value and must not leave the string
it was built in allocated: a script that polls a field would otherwise
grow the client without bound.
"""
import re
import socket
import unittest

from compat import long_bits, report, resident_kb
import network_regression
from network_regression import Client  # consumes binary path from argv

# One read per lookup path: a single field, a whole structure, the ban
# and channel lists of a joined channel, and a field that does not exist.
# $CHANNEL()->NICK is checked for its value only: that lookup also leaks
# its sorted copy of the nick list, which is a separate fault.
READS = ("$WINDOW()->REFNUM", "$WINDOW()->", "$CHANNEL(#x)->BANS",
         "$SERVER(0)->CHANNEL", "$WINDOW()->NOSUCH")
LOOPS = 20000
ROUNDS = 3
# Leaking the strings these reads build costs about 190 bytes a pass, some
# 11M over the measured rounds; a client that frees them stays flat.
SLACK_KB = 1024


class StructRead(unittest.TestCase):
    def setUp(self):
        self.client = Client(measure_rss=True)
        self.addCleanup(self.client.close)
        # On #x with peer, which the client learns from WHO, and one ban.
        self.client.send(
            b":bxreview!u@h JOIN :#x\r\n"
            b":test.local 352 bxreview #x u h test.local bxreview H@ :0 me\r\n"
            b":test.local 352 bxreview #x pu ph test.local peer H :0 peer\r\n"
            b":test.local 315 bxreview #x :End of WHO\r\n"
            b":peer!pu@ph MODE #x +b *!*@bad.example\r\n")
        self.client.barrier("joined")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def echoed(self, tag, text):
        c = self.client
        start = len(c.output)
        c.command(f"/eval echo {tag}={text}")
        c.barrier(tag.lower())
        lines = [line for line in c.output[start:].decode(errors="replace").splitlines()
                 if line.startswith(tag + "=")]
        self.assertTrue(lines, c.output[-2000:])
        return lines[-1][len(tag) + 1:]

    def test_values(self):
        self.assertEqual(self.echoed("REFNUM", "$WINDOW()->REFNUM"), "1")
        self.assertEqual(self.echoed("NICKNAME", "$SERVER(0)->NICKNAME"), "bxreview")
        self.assertEqual(self.echoed("NOSUCH", "$WINDOW()->NOSUCH"), "")
        self.assertEqual(self.echoed("EMPTY", "$WINDOW()->QUERY_NICK"), "")
        self.assertTrue(self.echoed("WHOLE", "$WINDOW()->").startswith("1,"))
        self.assertEqual(sorted(self.echoed("NICKS", "$CHANNEL(#x)->NICK").split(",")),
                         ["bxreview", "peer"])
        self.assertEqual(self.echoed("BANS", "$CHANNEL(#x)->BANS"), "*!*@bad.example")
        self.assertEqual(self.echoed("CHANNELS", "$SERVER(0)->CHANNEL"), "#x")
        self.assertEqual(self.echoed("SET", "$WINDOW()->PROMPT[bx]"), "bx")
        self.assertEqual(self.echoed("GET", "$WINDOW()->PROMPT"), "bx")

    def test_text_after_field_is_not_a_write(self):
        level = "$WINDOW()->WINDOW_LEVEL"
        prompt = "$WINDOW()->PROMPT"
        for field, value, text, expected in (
                (level, "4", level + " [x]", "4 [x]"),
                (level, "4", level + " [8]", "4 [8]"),
                (level, "4", level + " 8 foo", "4 8 foo"),
                (level, "4", level + " is 4", "4 is 4"),
                (level, "4", level + " is the level", "4 is the level"),
                (level, "4", f"<{level}> tail", "<4> tail"),
                (prompt, "p>", prompt + " hello", "p> hello"),
                (prompt, "p>", prompt + " is my prompt", "p> is my prompt")):
            with self.subTest(text=text):
                self.assertEqual(self.echoed("SET", f"{field}[{value}]"), value)
                expanded = self.echoed("READ", text)
                stored = self.echoed("GET", field)
                self.assertEqual((expanded, stored), (expected, value))

    def test_adjacent_writes(self):
        level = "$WINDOW()->WINDOW_LEVEL"
        prompt = "$WINDOW()->PROMPT"
        self.assertEqual(self.echoed("SET", level + "[8]"), "8")
        self.assertEqual(self.echoed("GET", level), "8")
        self.assertEqual(self.echoed("PROMPT", prompt + "[p>]"), "p>")
        # An empty value on a direct field leaves the previous value in place.
        self.assertEqual(self.echoed("EMPTY", prompt + "[]"), "p>")
        self.assertEqual(self.echoed("GET", prompt), "p>")

    def test_chained_field(self):
        field = "$CHANNEL(#x)->CSET->AINV"
        self.assertEqual(self.echoed("SET", field + "[5]"), "5")
        self.assertEqual(self.echoed("GET", field), "5")
        self.assertEqual(self.echoed("TAIL", f"<{field}> tail"), "<5> tail")
        self.assertEqual(self.echoed("SPACE", field + " [8]"), "5 [8]")
        self.assertEqual(self.echoed("GET", field), "5")

    def test_list_selectors(self):
        self.assertTrue(self.echoed("NICK", "$CHANNEL(#x)->NICK->peer").startswith("peer,"))
        ban = self.echoed("BAN", "$CHANNEL(#x)->BANS->*!*@bad.example")
        self.assertTrue(ban.startswith("*!*@bad.example,"))
        self.assertTrue(self.echoed("CHAN", "$SERVER(0)->CHANNEL->#x").startswith("#x,"))

    def test_channel_selector_with_greater_than(self):
        self.client.send(b":bxreview!u@h JOIN :#a\r\n"
                         b":bxreview!u@h JOIN :#a>b\r\n")
        self.client.barrier("channels")
        # A truncated key would still match the shorter channel.
        for channel in ("#a", "#a>b"):
            record = self.echoed("CHAN", f"$SERVER(0)->CHANNEL->{channel}")
            self.assertTrue(record.startswith(channel + ","), record)

    def test_ban_selector_with_greater_than(self):
        self.client.send(b":peer!pu@ph MODE #x +b *!*a>b@host\r\n")
        self.client.barrier("banned")
        record = self.echoed("BAN", "$CHANNEL(#x)->BANS->*!*a>b@host")
        self.assertTrue(record.startswith("*!*a>b@host,"), record)

    def test_arrow_in_nick_selector(self):
        # List lookups take a single key. No nick matches "peer->HOST".
        selector = "$CHANNEL(#x)->NICK->peer->HOST"
        self.assertEqual(self.echoed("NICK", selector), "")
        self.assertEqual(self.echoed("TAIL", selector + " tail"), " tail")

    def test_unsigned_int_fields(self):
        # Fields over unsigned int members were read as int: bit 31 read
        # negative.  A value read can be written back: 0 to 4294967295 in
        # its positive spelling, also where long is 32 bits.
        for n, value in enumerate(("7", "2147483648", "4294967295")):
            self.assertEqual(self.echoed(f"POS{n}", f"$NICK(peer)->FLOODCOUNT[{value}]"), value)
        self.assertEqual(self.echoed("PUB", "$NICK(peer)->STAT_PUB[2147483648]"), "2147483648")
        self.assertIn("4294967295", self.echoed("NICK", "$NICK(peer)->").split(","))
        # Every other write gives what it gave as an int row: my_atol()
        # (strtol, base 0) saturating at the bounds of long, then the low
        # 32 bits.  An empty write leaves the field alone.
        bits = long_bits(network_regression.BINARY)
        long_max, long_min = 2 ** (bits - 1) - 1, -2 ** (bits - 1)

        def as_int_row(n):
            return str(min(max(n, long_min), long_max) % 2 ** 32)

        writes = {"-1": "4294967295", "-2147483648": "2147483648", "0x10": "16", "010": "8",
                  "12abc": "12", "abc": "0",
                  "-3000000000": as_int_row(-3000000000), "-4294967295": as_int_row(-4294967295),
                  "4294967296": as_int_row(4294967296),
                  "99999999999999999999": as_int_row(99999999999999999999),
                  "-99999999999999999999": as_int_row(-99999999999999999999)}
        for n, (value, want) in enumerate(writes.items()):
            self.assertEqual(self.echoed(f"OTHER{n}", f"$NICK(peer)->KICKCOUNT[{value}]"), want, value)
        self.assertEqual(self.echoed("KEEP", "$NICK(peer)->KICKCOUNT[5]"), "5")
        self.assertEqual(self.echoed("EMPTY", "$NICK(peer)->KICKCOUNT[]"), "5")
        # A peer's DCC SEND offer of a file between 2 and 4 GiB, being
        # fetched; nothing is sent.  It is closed after: /QUIT with a DCC
        # open asks first.
        c = self.client
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        c.send(f":peer!pu@ph PRIVMSG bxreview :\x01DCC SEND big.bin 2130706433 {port} 3000000000\x01\r\n"
               .encode())
        c.barrier("offered")
        c.command("/dcc get peer big.bin")
        try:
            conn, _ = listener.accept()
            self.addCleanup(conn.close)
            item = self.echoed("ITEM", "$dccitem(1)")
            fd = re.search(r" #(\d+) ", item).group(1)
            self.assertEqual(self.echoed("SIZE", f"$DCC({fd})->FILESIZE"), "3000000000")
            self.assertIn("3000000000", self.echoed("DCC", f"$DCC({fd})->").split(","))
        finally:
            c.command("/dcc close get peer")

    def test_debug_level(self):
        # DEBUG is bit 31.  /WINDOW LEVEL and /LASTLOG held the level in an
        # int and stored it back sign-extended: 18446744071562067968.
        c = self.client
        c.command("/window level debug")
        self.assertEqual(self.echoed("LEVEL", "$WINDOW()->WINDOW_LEVEL"), "2147483648")
        c.command("/window level +msgs")
        self.assertEqual(self.echoed("PLUS", "$WINDOW()->WINDOW_LEVEL"), "2147483652")
        self.assertEqual(self.echoed("NAMES", "$winlevel()"), "MSGS DEBUG")
        c.command("/window level -debug")
        self.assertEqual(self.echoed("MINUS", "$WINDOW()->WINDOW_LEVEL"), "4")
        c.command("/window level +debug")
        self.assertEqual(self.echoed("ADD", "$WINDOW()->WINDOW_LEVEL"), "2147483652")
        c.command("/window lastlog_level debug")
        c.command("/lastlog")
        self.assertEqual(self.echoed("LASTLOG", "$WINDOW()->LASTLOG_LEVEL"), "2147483648")

    def test_lastlog_debug_filter(self):
        # /LASTLOG -DEBUG finds the DEBUG flag by doubling a mask from bit
        # 0; reaching bit 31 overflowed a signed int.
        c = self.client
        c.command("/window lastlog_level crap,debug")
        c.command("/xecho -level debug debug-entry")
        c.command("/xecho -level crap crap-entry")
        c.barrier("entries")
        start = len(c.output)
        c.command("/lastlog -debug")
        c.barrier("filtered")
        shown = bytes(c.output[start:])
        self.assertIn(b"debug-entry", shown)
        self.assertNotIn(b"crap-entry", shown)

    def test_wide_levels(self):
        # Bits 32 and up of a level are written only by scripts.  /LASTLOG
        # keeps the low 32 bits of LASTLOG_LEVEL, and /WINDOW LEVEL -DEBUG
        # clears bits 31 and up, as before DEBUG was kept unsigned.  Where
        # long is 32 bits a level has no bits 32 and up: nothing to check.
        if long_bits(network_regression.BINARY) == 32:
            report("SKIP", "1 case: long is 32 bits, a level has no bits 32 and up")
            return
        c = self.client
        self.assertEqual(self.echoed("SETLL", "$WINDOW()->LASTLOG_LEVEL[4294967296]"), "4294967296")
        c.command("/lastlog")
        self.assertEqual(self.echoed("LL", "$WINDOW()->LASTLOG_LEVEL"), "0")
        self.assertEqual(self.echoed("SETWL", "$WINDOW()->WINDOW_LEVEL[6442450944]"), "6442450944")
        c.command("/window level -debug")
        self.assertEqual(self.echoed("WL", "$WINDOW()->WINDOW_LEVEL"), "0")
        self.assertEqual(self.echoed("WLNAMES", "$winlevel()"), "NONE")

    def read_loop(self, tag):
        c = self.client
        body = ";".join(f"@x = [{read}]" for read in READS)
        c.command(f"/eval @i = 0;while (i < {LOOPS}) {{{body};@i++}}")
        self.assertEqual(self.echoed(tag, "$i"), str(LOOPS))

    def test_reads_do_not_grow_memory(self):
        # The first round settles the heap, and /WHILE's stack, at their
        # working size.
        self.read_loop("WARM")
        before = resident_kb(self.client.process.pid)
        for n in range(ROUNDS):
            self.read_loop(f"ROUND{n}")
        grown = resident_kb(self.client.process.pid) - before
        self.assertLess(grown, SLACK_KB,
                        f"{ROUNDS * LOOPS} passes of {len(READS)} reads grew the client by {grown}K")


if __name__ == "__main__":
    unittest.main(verbosity=2)
