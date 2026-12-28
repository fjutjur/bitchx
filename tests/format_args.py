#!/usr/bin/env python3
"""Text that reaches a printf-style format argument.  Loopback only.

Usage: python3 tests/format_args.py /absolute/path/to/BitchX
Imports Client from network_regression.  A nick given to /DC, as an alias
may pass one from a server line, and a digraph added with /DIGRAPH must be
used as text, never read as a format.  The DCC_REQUEST hook must show the
size from a DCC offer as sent.

$cparse() must take a format, and give a result, larger than an 8 MiB
stack.  Its result buffer must not be copied once for every few KB added:
that made the time grow with the square of the length.
"""
import os
import resource
import subprocess
import tempfile
import unittest

from compat import utf8_locale
from network_regression import BINARY, Client  # consumes binary path from argv

STACK = 8 << 20
RESET = 4       # $cparse() ends its result with ESC [ 0 m


def limit_stack():
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    if soft == resource.RLIM_INFINITY or soft > STACK:
        resource.setrlimit(resource.RLIMIT_STACK, (STACK, hard))


class FormatArgs(unittest.TestCase):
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

    def test_dc_nick_is_not_a_format(self):
        c = self.client
        for nick in ("%s%s%s%s%s%s%s%s", "%n%n%n%n"):
            c.command("/dc " + nick)
            c.barrier("dc-survived")

    def test_dc_offers_chat_to_the_nick(self):
        c = self.client
        c.command("/dc peer")
        c.wait_wire(lambda line: line == b"USERHOST peer")
        # Replies are matched to requests in order; the client asked about
        # itself at registration.
        c.send(b":test.local 302 bxreview :bxreview=+user@host.invalid\r\n"
               b":test.local 302 bxreview :peer=+user@host.invalid\r\n")
        c.wait_wire(lambda line: line.startswith(b"PRIVMSG peer :\x01DCC CHAT chat "))
        c.barrier("dc-offered")

    def test_dcc_request_shows_the_offered_size(self):
        c = self.client
        # The DCC_REQUEST hook must show the size from a SEND or RESEND
        # offer unchanged, also above 2^31.
        c.command("/set DCC_AUTOGET OFF")
        c.command("/on ^DCC_REQUEST * {echo DCC-REQUEST $*}")
        c.barrier("hook-ready")
        for kind, local, name in (("SEND", "GET", "big.bin"),
                                  ("RESEND", "REGET", "bigre.bin")):
            c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC {kind} {name} "
                   f"2130706433 5000 3000000000\x01\r\n".encode())
            c.barrier("offer-" + kind)
            self.assertIn(f"DCC-REQUEST peer {local} {name} 3000000000".encode(),
                          c.output, c.output[-1500:])

    def test_digraph_list_is_not_a_format(self):
        c = self.client
        # Stored as the pair "%n", which the listing prints first.
        c.command("/digraph -add n % x y")
        c.barrier("digraph-added")
        c.command("/digraph")
        c.barrier("digraph-listed")
        self.assertIn(b"%n x", c.output)


class LongCparse(unittest.TestCase):
    def run_script(self, *commands):
        """Run commands in a client without a server and with a stack of
        at most STACK bytes.  Returns its output and its CPU time."""
        with tempfile.TemporaryDirectory(prefix="bitchx-cparse-") as home:
            os.mkdir(os.path.join(home, ".BitchX"), 0o700)
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
            env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm",
                       LC_ALL=utf8_locale(),
                       ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            proc = subprocess.run(
                [BINARY, "-d", "-N", "-A", "-q", "-n", "bxreview"],
                input="\n".join(commands + ("/quit done", "")).encode(),
                cwd=home, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, preexec_fn=limit_stack, timeout=60)
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
        self.assertEqual(proc.returncode, 0, proc.stdout[-3000:])
        self.assertNotIn(b"runtime error:", proc.stdout)
        self.assertNotIn(b"ERROR: AddressSanitizer", proc.stdout)
        return proc.stdout, (after.ru_utime + after.ru_stime
                             - before.ru_utime - before.ru_stime)

    def test_format_larger_than_the_stack(self):
        size = 11000000
        output, _ = self.run_script(
            "/assign v abc",
            f"/@ big = [$[{size}_]v]",
            "/eval echo BIG=$strlen($big)",
            "/@ r = cparse($big)",
            f"/eval echo RESULT=$strlen($r)<$left(5 $r)><$mid({size - 5} 5 $r)>")
        self.assertIn(b"\nBIG=%d\n" % size, output)
        self.assertIn(b"\nRESULT=%d<abc__><_____>\n" % (size + RESET),
                      output, output[-1500:])

    def check_wide(self, width, seconds):
        # $$ keeps the expansion for $cparse() to make.
        output, cpu = self.run_script(
            f"/@ fmt = [$$[{width}_]0]",
            "/eval echo FORMAT=$fmt",
            "/@ r = cparse($fmt arg)",
            f"/eval echo RESULT=$strlen($r)<$left(5 $r)><$mid({width - 5} 5 $r)>")
        self.assertIn(b"\nFORMAT=$[%d_]0\n" % width, output)
        self.assertIn(b"\nRESULT=%d<arg__><_____>\n" % (width + RESET),
                      output, output[-1500:])
        self.assertLess(cpu, seconds)

    def test_wide_expansion(self):
        self.check_wide(9000000, 2.0)

    def test_wider_expansion(self):
        # Adding 2 KB at a time takes over ten times as long here as for
        # 9 MB, well above the limit also on a fast machine.
        self.check_wide(30000000, 4.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
