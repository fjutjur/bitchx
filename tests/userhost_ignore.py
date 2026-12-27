#!/usr/bin/env python3
"""USERHOST callbacks, connection lifetime and ignore masks.

Usage: python3 tests/userhost_ignore.py /absolute/path/to/BitchX
The reply's user and host are as long as the server likes.  The client has
to survive them, and the ignore list has to hold the right mask or nothing.
"""
import re
import subprocess
import time
import unittest
from unittest.mock import patch

from network_regression import Client  # consumes the binary path
from ban_masks import PtyClient
from server_hook_identity import Peer

# ":s 302 x :v=+" USER "@a" in the longest line the client reads (2045 bytes).
LONGEST_USER = 2030
# "*" USER "@a ALL -CRAP -PUBLIC" in the 2048 bytes the command has room for.
LAST_USER_THAT_FITS = 2027
# cluster() returns at most 128 bytes; a host without a dot is kept whole.
LAST_HOST_THAT_FITS = 128
REFUSED = b"too long for an ignore mask"
UNUSABLE = b"cannot be used in an ignore mask"


class UserhostTests(unittest.TestCase):
    def start(self, client):
        self.client = client
        self.addCleanup(self.client.close)
        self.step = 0
        return client

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)
        self.assertNotIn(b"buffer overflow detected", c.output)

    def barrier(self, what):
        self.step += 1
        self.client.barrier(f"{what}-{self.step}")

    def registered(self):
        c = self.start(Client())
        # USERHOST replies are matched to requests in order.
        self.assertIn(b"USERHOST bxreview", c.received)
        c.send(b":s 302 bxreview :bxreview=+x@y\r\n")
        self.barrier("own-userhost")
        return c


class FollowThroughTests(UserhostTests):
    def test_orignick_disconnected(self):
        c = self.registered()
        c.command("/disconnect offline")
        c.wait_wire(lambda line: line == b"QUIT :offline")
        c.wait_output("offline")
        start = len(c.output)
        c.command("/orignick foo")
        c.wait_output("asked")
        self.assertNotIn(b"(null)", c.output[start:])
        self.assertNotIn(b"Trying to regain", c.output[start:])

    def test_orignick_disconnected_during_query(self):
        c = self.registered()
        c.command('/on +SEND_TO_SERVER "% % USERHOST *" {disconnect stopped}')
        c.command("/orignick foo")
        c.wait_wire(lambda line: line == b"QUIT :stopped")
        c.wait_output("stopped")
        self.assertNotIn(b"Trying to regain", c.output)

    def expect_orignick_command(self, expected):
        line = self.client.wait_wire(lambda line: line in (b"USERHOST foo", b"NICK foo"))
        self.assertEqual(line, expected)

    def request_orignick(self, interval):
        c = self.registered()
        c.command(f"/set ORIGNICK_TIME {interval}")
        c.command("/orignick foo")
        self.expect_orignick_command(b"USERHOST foo")
        c.send(b":s 302 bxreview :\r\n")
        self.expect_orignick_command(b"NICK foo")
        return c

    def accept_orignick_retry(self):
        c = self.client
        c.send(b":s 302 bxreview :\r\n")
        self.expect_orignick_command(b"NICK foo")
        c.send(b":bxreview!x@y NICK :foo\r\n")
        self.barrier("regained")
        c.command("/eval echo current=<$N>")
        c.wait_output("nick")
        self.assertIn(b"current=<foo>", c.output)

    def test_orignick_retries_after_433(self):
        c = self.request_orignick(1)
        c.command("/eval echo before-433=<$SERVER(0)->ORIGNICK_PENDING>")
        c.wait_output("pending")
        self.assertIn(b"before-433=<1>", c.output)
        c.send(b":s 433 bxreview foo :Nickname in use\r\n")
        self.expect_orignick_command(b"USERHOST foo")
        c.command("/eval echo after-433=<$SERVER(0)->ORIGNICK_PENDING>")
        c.wait_output("rejected")
        self.assertIn(b"after-433=<0>", c.output, c.output[-300:])
        # Answer the owner lookup and the first timed poll while foo is busy.
        c.send(b":s 302 bxreview :foo=+user@host\r\n")
        self.expect_orignick_command(b"USERHOST foo")
        c.send(b":s 302 bxreview :foo=+user@host\r\n")
        self.expect_orignick_command(b"USERHOST foo")
        self.accept_orignick_retry()

    def test_orignick_waits_after_437_without_owner(self):
        interval = 1
        c = self.request_orignick(interval)
        rejected = time.monotonic()
        c.send(b":s 437 bxreview foo :Nick temporarily unavailable\r\n")
        # Only the owner lookup may go out immediately. Nick delay can
        # prevent a change even when every USERHOST reply is empty.
        self.expect_orignick_command(b"USERHOST foo")
        c.send(b":s 302 bxreview :\r\n")
        self.expect_orignick_command(b"USERHOST foo")
        self.assertGreaterEqual(time.monotonic() - rejected, interval)
        self.accept_orignick_retry()

    def test_orignick_no_poll_after_438_with_zero_interval(self):
        c = self.request_orignick(0)
        start = len(c.received)
        c.send(b":s 438 bxreview foo :Nick change too fast\r\n")
        self.expect_orignick_command(b"USERHOST foo")
        c.send(b":s 302 bxreview :\r\n")
        self.barrier("no-poll")
        c.command("/eval echo retry=<$istimer(orignick)>")
        c.wait_output("timer")
        self.assertIn(b"retry=<0>", c.output)
        self.assertEqual([line for line in c.received[start:]
                          if line in (b"USERHOST foo", b"NICK foo")], [b"USERHOST foo"])

    def test_nat_disconnect_stops_004(self):
        # NAT discovery is enabled only by the startup option -Z.
        launch = subprocess.Popen
        with patch.object(subprocess, "Popen",
                          lambda argv, **kw: launch([argv[0], "-Z", *argv[1:]], **kw)):
            c = self.start(Client())
        c.command("/ajoin #later")
        c.wait_wire(lambda line: line.startswith(b"JOIN #later"))
        c.command('/on +CONNECT "*" {echo unexpected-$toupper(connect)}')
        c.command('/on +004 "*" {echo unexpected-$toupper(myinfo)}')
        c.command('/on ^DISCONNECT "No Connection*" {echo unexpected-$toupper(send)}')
        c.command('/on +SEND_TO_SERVER "% % USERHOST *" {disconnect nat}')
        self.barrier("hooks")
        c.send(b":s 004 bxreview s 2.8 iow ovbnt\r\n")
        c.wait_wire(lambda line: line == b"QUIT :nat")
        c.wait_output("closed")
        self.assertEqual(re.findall(rb"unexpected-[A-Z]+", c.output), [])

    def test_kboot_does_not_kick_on_primary(self):
        # Keeping both connections open requires two windows.
        c = self.start(PtyClient())
        source = Peer()
        self.addCleanup(source.close)
        c.command(f"/window new server 127.0.0.1:{source.port}")
        source.accept()
        source.send(b":s 302 bxreview :bxreview=+x@y\r\n"
                    b":bxreview!x@y JOIN :#source\r\n"
                    b":peer!u@h PRIVMSG bxreview :reason\r\nPING :ready\r\n")
        source.wait_wire(lambda line: line.startswith(b"PONG ") and b"ready" in line)
        c.command('/on +SEND_TO_SERVER "1 % USERHOST *" '
                  '{disconnect 1 stopped;server -delete 1}')
        c.command("/relm -kboot victim")
        source.wait_wire(lambda line: line == b"QUIT :stopped")
        self.barrier("primary")
        self.assertIn(b"Deleting server [1]", c.output)
        self.assertFalse([line for line in c.received if line.startswith(b"KICK ")])


class IgnoreTests(UserhostTests):
    def setUp(self):
        self.registered()

    def reply(self, command, user, host, nick="v"):
        """Run an ignore command and answer its USERHOST with user@host."""
        c = self.client
        c.command(f"/{command} {nick}")
        c.wait_wire(lambda line: line.upper() == b"USERHOST " + nick.upper().encode())
        line = f":s 302 x :{nick}=+{user}@{host}\r\n".encode()
        self.assertLessEqual(len(line) - 2, 2045, "the client would drop this line")
        c.send(line)
        self.barrier("replied")

    def ignores(self):
        """(entries, length, text without its u's) of the whole ignore list."""
        c = self.client
        self.step += 1
        tag = f"igstate-{self.step}"
        c.command(f"/eval echo $toupper({tag}) $numwords($igmask(*)) "
                  "$strlen($igmask(*)) <$strip(u $igmask(*))>")
        self.barrier("listed")
        found = re.search(tag.upper().encode() + rb" (\d+) (\d+) <([^>]*)>", bytes(c.output))
        self.assertTrue(found, c.output[-1500:])
        return int(found[1]), int(found[2]), found[3].decode()

    def clear(self):
        self.client.command("/eval ignore $igmask(*) none")
        self.assertEqual(self.ignores(), (0, 0, ""))

    def assert_refused(self, times=1):
        self.assertEqual(self.client.output.count(REFUSED), times, self.client.output[-1500:])
        self.assertEqual(self.ignores(), (0, 0, ""))

    def user_mask(self, length):
        return (1, len("*!*") + length + len("@a"), "*!*@a")

    def host_mask(self, length):
        return (1, len("*!*@") + length, "*!*@")

    def test_ig_user_at_and_past_the_limit(self):
        for command in ("ig", "igt", "ig +user"):
            with self.subTest(command=command):
                self.reply(command, "u" * LAST_USER_THAT_FITS, "a")
                self.assertEqual(self.ignores(), self.user_mask(LAST_USER_THAT_FITS))
                self.clear()
        self.assertNotIn(REFUSED, self.client.output)

    def test_ig_refuses_user_that_does_not_fit(self):
        refused = 0
        for command in ("ig", "igt", "ig +user"):
            for length in (LAST_USER_THAT_FITS + 1, LONGEST_USER):
                with self.subTest(command=command, length=length):
                    self.reply(command, "u" * length, "a")
                    refused += 1
                    self.assert_refused(refused)

    def test_igh_host_at_and_past_the_limit(self):
        refused = 0
        for command in ("igh", "ight", "ig +host"):
            with self.subTest(command=command):
                self.reply(command, "i", "u" * LAST_HOST_THAT_FITS)
                self.assertEqual(self.ignores(), self.host_mask(LAST_HOST_THAT_FITS))
                self.clear()
                for length in (LAST_HOST_THAT_FITS + 1, 2000):
                    self.reply(command, "i", "u" * length)
                    refused += 1
                    self.assert_refused(refused)

    def test_ig_user_refuses_host_cluster_would_cut(self):
        self.reply("ig", "i", "u" * (LAST_HOST_THAT_FITS + 1))
        self.assert_refused()

    def test_unig_with_long_replies(self):
        c = self.client
        self.reply("igh", "i", "a")
        listed = self.ignores()
        self.assertEqual(listed, (1, len("*!*@a"), "*!*@a"))
        # An unignore by host that cluster() would cut matches nothing.
        self.reply("unigh", "i", "u" * (LAST_HOST_THAT_FITS + 1))
        self.assertEqual(c.output.count(REFUSED), 1, c.output[-1500:])
        self.assertEqual(self.ignores(), listed)
        # nick!user@host is only compared with the list, and it fits.
        self.reply("unig", "u" * LONGEST_USER, "a")
        self.assertEqual(self.ignores(), (0, 0, ""))
        self.assertEqual(c.output.count(REFUSED), 1, c.output[-1500:])

    def test_ig_from_channel_userhost(self):
        # No USERHOST is sent for somebody the client shares a channel with.
        c = self.client
        c.send(b":bxreview!x@y JOIN #c\r\n")
        for nick, length in (("fits", LAST_USER_THAT_FITS), ("long", LAST_USER_THAT_FITS + 1)):
            c.send(f":{nick}!{'u' * length}@a JOIN #c\r\n".encode())
        self.barrier("joined")
        asked = len(c.received)
        c.command("/ig long")
        self.barrier("ignored")
        self.assert_refused()
        c.command("/ig fits")
        self.barrier("ignored")
        self.assertEqual(self.ignores(), self.user_mask(LAST_USER_THAT_FITS))
        self.assertFalse([line for line in c.received[asked:]
                          if line.upper().startswith(b"USERHOST")])

    def test_timed_ignore_expires(self):
        c = self.client
        c.command("/set IGNORE_TIME 1")
        self.reply("igt", "u" * LAST_USER_THAT_FITS, "a")
        self.assertEqual(self.ignores(), self.user_mask(LAST_USER_THAT_FITS))
        end = time.monotonic() + 8
        while self.ignores()[0] and time.monotonic() < end:
            time.sleep(0.2)
        self.assertEqual(self.ignores(), (0, 0, ""))

    def test_timed_ignore_keeps_its_tail(self):
        # The timer's command is the time, the mask and NONE.  With a long
        # time and the longest mask it has to stay whole: without NONE the
        # timer removes nothing.
        c = self.client
        c.command("/set IGNORE_TIME 100000000")
        self.reply("igt", "u" * LAST_USER_THAT_FITS, "a")
        self.assertEqual(self.ignores(), self.user_mask(LAST_USER_THAT_FITS))
        for ref in range(1, 6):
            c.command(f"/eval echo $toupper(timer-tail) $strlen($timer({ref}))"
                      f" <$right(5 $timer({ref}))>")
        self.barrier("timers-shown")
        found = [tail for size, tail in
                 re.findall(rb"TIMER-TAIL (\d+) <([^>]*)>", bytes(c.output))
                 if int(size) > LAST_USER_THAT_FITS]
        self.assertEqual(found, [b" NONE"], c.output[-1500:])

    def assert_unusable(self, times):
        self.assertEqual(self.client.output.count(UNUSABLE), times, self.client.output[-1500:])
        self.assertEqual(self.ignores(), (0, 0, ""))

    def test_user_bytes_that_masks_give_a_meaning(self):
        # "*,u@a" is the masks "*" and "u@a", and "*" is everybody; the
        # other bytes split, divide or widen a mask in the same way.
        unusable = 0
        for command in ("ig", "igt", "ig +user"):
            for user in (",u", "u,", "i!u", "u*", "?", "u%", "u\\", "u\tu", "~"):
                with self.subTest(command=command, user=user):
                    self.reply(command, user, "a")
                    unusable += 1
                    self.assert_unusable(unusable)
        # A host mask does not hold the user.
        self.reply("igh", ",u", "a")
        self.assertEqual(self.ignores(), (1, len("*!*@a"), "*!*@a"))
        self.assert_unusable_count(unusable)

    def assert_unusable_count(self, times):
        self.assertEqual(self.client.output.count(UNUSABLE), times, self.client.output[-1500:])

    def test_host_bytes_that_masks_give_a_meaning(self):
        unusable = 0
        for command in ("ig", "igh", "ight", "ig +host"):
            for host in ("", "a,b", "a!b", "a@b", "*", "a?", "a%b", "a\\", "a\tb"):
                with self.subTest(command=command, host=host):
                    self.reply(command, "i", host)
                    unusable += 1
                    self.assert_unusable(unusable)

    def test_comma_in_channel_userhost(self):
        c = self.client
        c.send(b":bxreview!x@y JOIN #c\r\n:v!,u@a JOIN #c\r\n")
        self.barrier("joined")
        c.command("/ig v")
        self.barrier("ignored")
        self.assert_unusable(1)

    def test_host_without_a_dot(self):
        # A bare name or an IPv6 address is ignored as that one host.  It
        # used to cluster to "*" when it ended in a digit, and "*!*@*" is
        # everybody.
        for command in ("igh", "ight", "ig +host", "ig"):
            for host in ("foo1", "2001:db8::1", "::1", "localhost"):
                with self.subTest(command=command, host=host):
                    self.reply(command, "i", host)
                    mask = ("*!*i@" if command == "ig" else "*!*@") + host
                    self.assertEqual(self.ignores(), (1, len(mask), mask))
                    self.reply("unig" if command == "ig" else "unigh", "i", host)
                    self.assertEqual(self.ignores(), (0, 0, ""))
        self.assertNotIn(UNUSABLE, self.client.output)
        self.assertNotIn(REFUSED, self.client.output)

    def test_ipv6_prefix_ignores_its_64_only(self):
        # /IGH on an IPv6 user ignores the /64 the address is in, as the
        # server writes it: the neighbours in it and nobody outside it.
        c = self.client
        self.reply("igh", "i", "2001:db8:0:1::5")
        mask = "*!*@2001:db8:0:1:*"
        self.assertEqual(self.ignores(), (1, len(mask), mask))
        for nick, host in (("self", "2001:db8:0:1::5"), ("sibling", "2001:db8:0:1:9::1"),
                           ("upper", "2001:DB8:0:1::A"), ("next", "2001:db8:0:2::5"),
                           ("ten", "2001:db8:0:10::5"), ("short", "2001:db8::5")):
            c.send(f":{nick}!x@{host} PRIVMSG bxreview :said-by-{nick}\r\n".encode())
        self.barrier("messages")
        for nick in ("next", "ten", "short"):
            self.assertIn(f"said-by-{nick}".encode(), c.output)
        for nick in ("self", "sibling", "upper"):
            self.assertNotIn(f"said-by-{nick}".encode(), c.output)
        self.reply("unigh", "i", "2001:db8:0:1::77")
        self.assertEqual(self.ignores(), (0, 0, ""))
        self.reply("ig", "i", "2001:db8:0:1::5")
        mask = "*!*i@2001:db8:0:1:*"
        self.assertEqual(self.ignores(), (1, len(mask), mask))
        self.assertNotIn(UNUSABLE, c.output)

    def test_ipv6_lookalike_is_still_refused(self):
        # The "*" in a prefix mask is ours.  One that the server sends is
        # not, with however much of an address in front of it.
        unusable = 0
        for command in ("igh", "ig"):
            for host in ("2001:db8:0:1:*", "2001:db8:0:1::5,x", "2001:db8:0:1::?",
                         "2001:db8:0:1::5!x", "*:db8:0:1::5"):
                with self.subTest(command=command, host=host):
                    self.reply(command, "i", host)
                    unusable += 1
                    self.assert_unusable(unusable)

    def test_long_host_with_a_short_cluster(self):
        host = "x" * 60 + "." + "y" * 60 + ".example.com"
        self.assertGreater(len(host), LAST_HOST_THAT_FITS)
        for command in ("igh", "ig"):
            with self.subTest(command=command):
                self.reply(command, "i", host)
                user = "i" if command == "ig" else ""
                mask = f"*!*{user}@*.example.com"
                self.assertEqual(self.ignores(), (1, len(mask), mask))
                self.reply("unig" if user else "unigh", "i", host)
                self.assertEqual(self.ignores(), (0, 0, ""))
        self.assertNotIn(REFUSED, self.client.output)

    def test_unknown_option_asks_nothing(self):
        c = self.client
        asked = len(c.received)
        for command in ("ig +bogus v", "ig -bogus v", "unig +x v", "igt -hosts v"):
            c.command("/" + command)
        self.barrier("options")
        self.assertFalse([line for line in c.received[asked:]
                          if line.upper().startswith(b"USERHOST")])
        self.assertEqual(self.ignores(), (0, 0, ""))

    def test_numeric_host_at_and_past_the_limit(self):
        # A host that ends in a digit keeps everything up to its last dot
        # and gets a "*" after it.
        fits = "1." * 63
        self.reply("igh", "i", fits + "1")
        mask = "*!*@" + fits + "*"
        self.assertEqual(self.ignores(), (1, len(mask), mask))
        self.clear()
        for refused, count in enumerate((64, 70), 1):
            self.reply("igh", "i", "1." * count + "1")
            self.assert_refused(refused)
        self.reply("ig", "i", fits + "1")
        mask = "*!*i@" + fits + "*"
        self.assertEqual(self.ignores(), (1, len(mask), mask))

    def test_numeric_host_with_many_dots(self):
        # However many dots there are, the mask keeps the host up to the
        # last one, and a host that long does not fit.  Counted in a char,
        # 128 to 255 dots kept nothing ("*"), 256 kept nothing and 257 kept
        # only "192.".
        refused = 0
        for dots in (127, 128, 255, 256, 257):
            host = "192." + "1." * (dots - 1) + "1"
            self.assertEqual(host.count("."), dots)
            for command in ("igh", "ig", "ight", "ig +host"):
                with self.subTest(dots=dots, command=command):
                    self.reply(command, "i", host)
                    refused += 1
                    self.assert_refused(refused)
        self.assertNotIn(UNUSABLE, self.client.output)
        # The most dots a mask has room for: 126 of them between two digits.
        host = "1" + "." * 126 + "1"
        self.reply("igh", "i", host)
        mask = "*!*@1" + "." * 126 + "*"
        self.assertEqual(self.ignores(), (1, len(mask), mask))
        self.reply("unigh", "i", host)
        self.assertEqual(self.ignores(), (0, 0, ""))
        self.reply("igh", "i", "1" + "." * 127 + "1")
        self.assert_refused(refused + 1)

    def test_unig_removes_every_entry_that_matches(self):
        c = self.client
        for mask in ("*!*@*.example.com", "*!alice@*.example.com", "*!*@*.example.org"):
            c.command(f"/ignore {mask} all")
        self.assertEqual(self.ignores()[0], 3)
        self.reply("unig", "alice", "a.example.com")
        self.assertEqual(self.ignores(), (1, len("*!*@*.example.org"), "*!*@*.example.org"))

    def test_unig_removes_an_entry_longer_than_a_line(self):
        # The command that removes an entry has to hold all of it.
        c = self.client
        stars = 2040
        c.command(f"/eval ignore $repeat({stars} *) all")
        entry = (1, stars + len("!*@*"), "*" * stars + "!*@*")
        self.assertEqual(self.ignores(), entry)
        self.assertGreater(entry[1] + len(" NONE"), 2048)
        c.command("/ignore *!*@*.example.org all")
        self.assertEqual(self.ignores()[0], 2)
        self.reply("unig", "i", "a")
        self.assertEqual(self.ignores(), (1, len("*!*@*.example.org"), "*!*@*.example.org"))
        c.command(f"/eval ignore $repeat({stars} *) all")
        self.reply("unigh", "i", "a")
        self.assertEqual(self.ignores(), (1, len("*!*@*.example.org"), "*!*@*.example.org"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
