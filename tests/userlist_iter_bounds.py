#!/usr/bin/env python3
"""Walks over the whole userlist.  Loopback only.

Usage: python3 tests/userlist_iter_bounds.py /absolute/path/to/BitchX
The userlist is kept in two hash tables, by host and by channel, and a
plain list for the rest.  next_userlist() goes through all three.  After
an entry in the last bucket of a table it read past the end of the
channel table.  Users are added here so that they fall in chosen buckets;
/USERLIST and /SAVE must then give each of them once, and a sanitizer
build must not stop.

After the last host bucket the read was so far past the channel table
that it could land in the host table, where a sanitizer build sees
nothing wrong.  With a user in every host bucket such a read gives a user
a second time and leaves out those listed by channel.
"""
import unittest

from network_regression import Client  # consumes the binary path

# As in source/user.c.
HOST_BUCKETS = 501
CHANNEL_BUCKETS = 20


def bucket(text, size):
    """hash_name() of source/user.c, for text without wildcards."""
    value = 0
    for byte in text.lower().encode():
        value = (value << 4) + byte
        high = value & 0xF0000000
        value = (value ^ (high >> 24)) & ~high
    return value % size


def in_bucket(form, wanted, size):
    """The first form.format(n) that falls in the wanted bucket."""
    return next(text for text in map(form.format, range(100000))
                if bucket(text, size) == wanted)


def by_host(nick, wanted):
    host = in_bucket("@h{}.example", wanted, HOST_BUCKETS)
    return nick, f"{nick}{host}", "*"


def by_channel(nick, wanted):
    # A wildcard after the @ keeps the entry out of the host table.
    channel = in_bucket("#c{}", wanted, CHANNEL_BUCKETS)
    return nick, f"{nick}@*.example", channel


FIRST_HOST = by_host("hostfirst", 0)
LAST_HOST = by_host("hostlast", HOST_BUCKETS - 1)
FIRST_CHANNEL = by_channel("chanfirst", 0)
LAST_CHANNEL = by_channel("chanlast", CHANNEL_BUCKETS - 1)
UNHASHED = ("unhashed", "unhashed@*.example", "*")


class UserlistIterBounds(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def check(self, *users):
        c = self.client
        for nick, host, channel in users:
            c.command(f"/adduser {nick}!{host} {channel} OPS")
        # The hook prints a line that nothing else prints.
        c.command("/on ^userlist * {echo $toupper(listed) $1 $2 $3}")
        c.command("/userlist")
        c.barrier("listed")
        lines = c.output.decode(errors="replace").splitlines()
        listed = [tuple(line.split()[1:]) for line in lines
                  if line.startswith("LISTED ")]
        self.assertEqual(sorted(listed), sorted(users))

        c.command("/save")
        c.barrier("saved")
        saved = [line.split()[1:3]
                 for path in (c.path / ".BitchX").glob("*.sav")
                 for line in path.read_text().splitlines()
                 if line.startswith("ADDUSER ")]
        self.assertEqual(sorted(saved),
                         sorted([f"{nick}!{host}", channel]
                                for nick, host, channel in users))

    def test_last_host_bucket(self):
        self.check(LAST_HOST)

    def test_last_channel_bucket(self):
        self.check(LAST_CHANNEL)

    def test_last_channel_bucket_then_unhashed(self):
        self.check(LAST_CHANNEL, UNHASHED)

    def test_every_host_bucket_then_channel(self):
        self.check(*(by_host(f"host{n}", n) for n in range(HOST_BUCKETS)),
                   FIRST_CHANNEL, UNHASHED)

    def test_all_lists(self):
        self.check(FIRST_HOST, LAST_HOST, FIRST_CHANNEL, LAST_CHANNEL,
                   UNHASHED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
