#!/usr/bin/env python3
"""cluster() and the masks its callers build from a host.

Usage: python3 tests/cluster_masks.py /absolute/path/to/BitchX
A clustered host stands for the hosts next to it, never for every host: a
host without a dot (a bare name, an IPv6 address) is kept whole.
"""
import re
import unittest

from network_regression import Client  # consumes the binary path

IPV6 = ("2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "::1", "fe80::a",
        "2001:db8::abcd")
DOTLESS = ("localhost", "foo1", "7", "ABCD:EF12:3456:IP", "user/cloak", "x")
# Dotted hosts keep the masks they have always had.
DOTTED = {
    "10.20.30.40": "10.20.30.*",
    "10.1": "10.*",
    "::ffff:1.2.3.4": "::ffff:1.2.3.*",
    "a.b.c.example.com": "*.example.com",
    "example.com": "*example.com",
    "host.example.net": "*.example.net",
    "www.example.com.au": "*.example.com.au",
    "x.compaq.example.org": "*.compaq.example.org",
    "host1.example.com5": "host1.example.*",
    "2001:db8:x.cloak.example.net": "*.example.net",
    "host.example.com.": "*.example.com.",
    "i@a.b.example.com": "i@*.example.com",
    "~i@a.b.example.com": "~*@*.example.com",
    "longidentity@a.b.example.com": "longiden*@*.example.com",
}
WITH_USER = {
    "i@2001:db8::1": "i@2001:db8::1",
    "~i@foo1": "~*@foo1",
    "longidentity@localhost": "longiden*@localhost",
}


class ClusterTests(unittest.TestCase):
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

    def clusters(self, hosts):
        c = self.client
        tags = {}
        for host in hosts:
            self.step += 1
            tags[host] = f"cluster-{self.step}"
            c.command(f"/eval echo $toupper({tags[host]}) <$cluster({host})>")
        self.barrier("clustered")
        found = {}
        for host, tag in tags.items():
            match = re.search(tag.upper().encode() + rb" <([^>]*)>", bytes(c.output))
            self.assertTrue(match, host)
            found[host] = match[1].decode()
        return found

    def join_as_op(self, members):
        """Be an operator of #c with members, a list of (nick, user, host)."""
        c = self.client
        c.send(b":bxreview!x@y JOIN #c\r\n")
        for nick, user, host in members:
            c.send(f":{nick}!{user}@{host} JOIN #c\r\n".encode())
        c.send(b":s MODE #c +o bxreview\r\n")
        self.barrier("joined")

    def sent_since(self, mark, word):
        return [line.decode(errors="replace") for line in self.client.received[mark:]
                if line.upper().startswith(word.upper().encode())]

    def test_host_without_a_dot_is_kept_whole(self):
        found = self.clusters(IPV6 + DOTLESS)
        self.assertEqual(found, {host: host for host in IPV6 + DOTLESS})

    def test_dotted_hosts_cluster_as_before(self):
        self.assertEqual(self.clusters(DOTTED), DOTTED)

    def test_user_part_with_a_host_without_a_dot(self):
        self.assertEqual(self.clusters(WITH_USER), WITH_USER)

    def test_long_host_without_a_dot(self):
        # The result holds 128 bytes; more than that is cut, not widened.
        found = self.clusters(("x" * 128, "x" * 200))
        self.assertEqual(found["x" * 128], "x" * 128)
        self.assertEqual(found["x" * 200], "x" * 128)

    def test_ban_types(self):
        c = self.client
        self.join_as_op([("v", "i", "2001:db8::1"), ("w", "i", "foo1")])
        expected = {
            "normal": ("v!*i@2001:db8::1", "w!*i@foo1"),
            "better": ("*!*i@2001:db8::1", "*!*i@foo1"),
            "host": ("*!*@2001:db8::1", "*!*@foo1"),
            "domain": ("*!*@2001:db8::1", "*!*@foo1"),
            "user": ("*!i@2001:db8::1", "*!i@foo1"),
        }
        for bantype, masks in expected.items():
            with self.subTest(bantype=bantype):
                c.command(f"/bantype {bantype}")
                mark = len(c.received)
                c.command("/ban v")
                c.command("/ban w")
                self.barrier("banned")
                modes = self.sent_since(mark, "MODE #c")
                self.assertEqual([mode.split()[-1] for mode in modes], list(masks), modes)

    def test_mass_ban(self):
        c = self.client
        self.join_as_op([("v", "i", "2001:db8::1"), ("w", "j", "foo1"),
                         ("z", "k", "a.b.example.com")])
        mark = len(c.received)
        c.command("/mb")
        self.barrier("mass-banned")
        modes = " ".join(self.sent_since(mark, "MODE #c"))
        for mask in ("*!*i@2001:db8::1", "*!*j@foo1", "*!*k@*.example.com"):
            self.assertIn(mask + " ", modes + " ")
        self.assertNotRegex(modes, r"@\*( |$)")

    def test_lame_ident_ban(self):
        c = self.client
        c.command("/set LAMEIDENT ON")
        self.join_as_op([])
        c.command("/cset #c LAMEIDENT ON")
        self.barrier("lame-on")
        mark = len(c.received)
        c.send(b":v!i\x02d@2001:db8::1 JOIN #c\r\n:w!i\x02d@foo1 JOIN #c\r\n"
               b":z!i\x02d@a.b.example.com JOIN #c\r\n")
        self.barrier("lame-joined")
        modes = self.sent_since(mark, "MODE #c +b")
        self.assertEqual(modes, ["MODE #c +b *!*@2001:db8::1", "MODE #c +b *!*@foo1",
                                 "MODE #c +b *!*@*.example.com"])

    def test_adduser_with_ppp(self):
        c = self.client
        for nick, host, mask in (("v", "2001:db8::1", "i@2001:db8::1"),
                                 ("w", "foo1", "i@foo1"),
                                 ("z", "a.b.example.com", "i@*.example.com")):
            with self.subTest(host=host):
                mark = len(c.received)
                c.command(f"/adduser -ppp {nick} #c")
                c.wait_wire(lambda line: line.upper() == b"USERHOST " + nick.upper().encode())
                c.send(f":s 302 x :{nick}=+i@{host}\r\n".encode())
                self.barrier("added")
                notices = self.sent_since(mark, f"NOTICE {nick} :You have been added")
                self.assertEqual(len(notices), 1, c.received[mark:])
                self.assertIn(f" as *!{mask} ", notices[0])
        # Given as nick!user@host, the host is clustered as well.
        c.command("/adduser -ppp y!j@2001:db8::2 #c")
        self.barrier("added-by-mask")
        self.assertIn(b"j@2001:db8::2", c.output)

    def test_ignore_by_host(self):
        c = self.client
        for command, host, mask in (("igh", "2001:db8::1", "*!*@2001:db8::1"),
                                    ("ig +host", "foo1", "*!*@foo1"),
                                    ("ig", "2001:db8::1", "*!*i@2001:db8::1")):
            with self.subTest(command=command, host=host):
                c.command(f"/{command} v")
                c.wait_wire(lambda line: line.upper() == b"USERHOST V")
                c.send(f":s 302 x :v=+i@{host}\r\n".encode())
                self.barrier("ignored")
                c.command("/eval echo $toupper(igmask) <$igmask(*)>")
                self.barrier("listed")
                found = re.findall(rb"IGMASK <([^>]*)>", bytes(c.output))
                self.assertEqual(found[-1].decode(), mask)
                c.command("/eval ignore $igmask(*) none")
        self.assertNotIn(b"cannot be used in an ignore mask", c.output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
