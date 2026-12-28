#!/usr/bin/env python3
"""Check nicknames on IRC and DCC BOT links before the server sends 001.

Usage: python3 tests/unregistered_nick.py /absolute/path/to/BitchX
"""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import unittest

from compat import utf8_locale


BINARY = str(Path(sys.argv.pop(1)).resolve())
PLACEHOLDER = b"<Nickname not registered yet>"


class UnregisteredNick(unittest.TestCase):
    def start(self, *args, stdin=subprocess.PIPE, stdout=subprocess.PIPE):
        temp = tempfile.TemporaryDirectory(prefix="bx-home.")
        self.addCleanup(temp.cleanup)
        home = temp.name
        (Path(home) / ".BitchX").mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM="xterm",
                   LC_ALL=utf8_locale(), ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        mode = ["-d"] if stdin == subprocess.PIPE else []
        self.client = subprocess.Popen(
            [BINARY, *mode, "-A", "-q", "-n", "bxwire", *args], cwd=home, env=env,
            stdin=stdin, stdout=stdout, stderr=subprocess.STDOUT)
        self.addCleanup(self.stop)

    def stop(self):
        if self.client.poll() is None:
            self.client.kill()
            self.client.communicate(timeout=5)

    def commands(self, data):
        self.client.stdin.write(data)
        self.client.stdin.flush()

    def finish(self):
        out = self.client.communicate(b"/quit\n", timeout=10)[0]
        self.check_exit(out)
        self.assertNotIn(PLACEHOLDER, out)
        return re.sub(rb"\x1b\[[0-9;]*m", b"", out)

    def check_exit(self, out):
        self.assertEqual(self.client.returncode, 0, out[-3000:])
        self.assertNotIn(b"ERROR: AddressSanitizer", out)
        self.assertNotIn(b"runtime error:", out)

    def connect(self, **streams):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(10)
            self.start("127.0.0.1:%d" % listener.getsockname()[1], **streams)
            conn, _ = listener.accept()
        self.addCleanup(conn.close)
        conn.settimeout(10)
        self.irc = conn.makefile("rb")
        self.addCleanup(self.irc.close)
        # Read complete registration lines, withholding 001 throughout.
        self.assertTrue(self.irc.readline().startswith(b"USER "))
        self.assertEqual(self.irc.readline(), b"NICK bxwire\r\n")

    def test_irc_commands(self):
        self.connect()
        self.commands(b"/set NUM_OF_WHOWAS 7\n/umode +i\n/whois\n/wii\n/whowas\n"
                      b"/deoper\n/nick\n/forward peer\n/unforward\n/quote PING :done\n")
        lines = []
        while True:
            line = self.irc.readline()
            self.assertTrue(line, lines)
            if line == b"PING :done\r\n":
                break
            lines.append(line.rstrip(b"\r\n"))
        self.assertNotIn(PLACEHOLDER, b"\n".join(lines))
        self.assertEqual(lines, [
            b"MODE bxwire +i", b"WHOIS bxwire", b"WHOIS bxwire bxwire",
            b"WHOWAS bxwire 7", b"MODE bxwire -o",
            b"NOTICE peer :bxwire is now forwarding messages to you",
            b"NOTICE peer :bxwire is no longer forwarding to you",
        ])
        out = self.finish()
        self.assertRegex(out, rb"Your nickname is bxwire\r?\n")
        self.assertIn(b"A nickname change to bxwire is pending.", out)

    def test_oper_commands(self):
        # Line mode skips window creation and interactive password prompts.
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        with tempfile.TemporaryFile() as output:
            self.connect(stdin=slave, stdout=output)
            os.write(master, b"/set OPER_MODES sw\n/set USERMODE +i\n/ov on\n")
            self.assertEqual(self.irc.readline(), b"MODE bxwire +sw\r\n")
            os.write(master, b"/ov off\n/oper\ntestpass\n")
            self.assertEqual(self.irc.readline(), b"MODE bxwire -sw+i\r\n")
            self.assertEqual(self.irc.readline(), b"OPER bxwire testpass\r\n")
            os.write(master, b"/quit\n")
            self.client.wait(timeout=10)
            output.seek(0)
            self.check_exit(output.read())

    def bot(self, nick):
        self.commands(b"/dcc bot %s\n" % nick)
        offer = self.irc.readline()
        self.assertTrue(offer.startswith(b"PRIVMSG %s :\x01DCC BOT " % nick), offer)
        port = int(offer.rstrip(b"\r\n\x01").split()[-1])
        bot = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.addCleanup(bot.close)
        # Wait for the client to accept the link before sending to it.
        self.assertEqual(self.irc.readline(), b"PING :bot-ready\r\n")
        return bot

    def test_bot_link(self):
        self.connect()
        self.commands(b"/set BOT_MODE ON\n/on ^DCC_CONNECT * {quote PING :bot-ready}\n")
        with self.bot(b"peera").makefile("rb") as wire:
            self.commands(b"/csay hello there\n/cwhom other\n")
            self.assertEqual(wire.readline(), b"chan bxwire 0 bxwire@bxwire hello there\n")
            self.assertEqual(wire.readline(), b"whom -1:bxwire@bxwire other 0\n")
            peer = self.bot(b"peerb")
            # A request addressed to us must not be relayed to peera.
            peer.sendall(b"who bob bxwire 0\n")
            peer.sendall(b"chan peerb 0 bob@peerb relayed text\nwho bob other 0\n")
            self.assertEqual(wire.readline(), b"chan bxwire 0 bob@peerb relayed text\n")
            self.assertEqual(wire.readline(), b"who bob@bxwire other 0\n")
        self.finish()

    def test_disconnected_nick(self):
        self.start("-N", "127.0.0.1:1")
        self.commands(b"/nick\n")
        self.assertRegex(self.finish(), rb"Your nickname is bxwire\r?\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
