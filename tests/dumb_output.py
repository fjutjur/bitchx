#!/usr/bin/env python3
"""Dumb mode (-d) must not pass terminal controls from the network to stdout.

Usage: python3 tests/dumb_output.py /absolute/path/to/BitchX
Loopback server only.  Without a full-screen terminal every line goes to
stdout, and people still read that in a terminal.  A channel name, nick,
topic, message or server name must not be able to send ESC, CSI, OSC, a
C1 control, BS, DEL or form feed there, in a UTF-8 locale or another.
The client's own colour changes (ESC [ digits m) and valid UTF-8 stay as
they are.
"""
import re
import subprocess
import unittest

import network_regression
from compat import utf8_locale
from network_regression import Client  # consumes the binary path

UTF8_LOCALE = utf8_locale()
# The colour changes the client's formats write; with DISPLAY_ANSI on a
# server may send these too.
SGR = re.compile(rb"\x1b\[[0-9;]*m")
# Terminal controls: 7-bit CSI (a status report request and a screen
# clear), OSC closed by BEL and by ST, 8-bit CSI, OSC and ST, the same as
# UTF-8 encoded C1, DCS, ENQ, BS, SO and DEL.  The parser splits a line at
# CR, so a server cannot send one.
NAME = (b"\x1b[6n\x1b[2J\x1b]0;T\x07\x1b]2;U\x1b\\\x9b6n\x9d0;V\x9c"
        b"\xc2\x9b6n\xc2\x9d0;W\x07\x90q\x9c\x05\x08\x0e\x7f")
# VT and FF as well; the parser takes them for spaces between words.
HOSTILE = NAME + b"\x0b\x0c"
# U+015B ends in byte 0x9b, U+00A0 is the first character after C1.
TEXT = "\u015b\u00e9\u00a0\u65e5\u672c".encode()


def cat_v(data, utf8):
    """Control characters the way "cat -v" shows them.  In a UTF-8 locale
    a C1 control may also come encoded as UTF-8."""
    if utf8:
        data = re.sub(rb"\xc2([\x80-\x9f])", rb"\1", data)
    out = b""
    for byte in data:
        if byte < 0x20 or byte == 0x7f:
            out += b"^" + bytes([byte ^ 0x40])
        elif 0x80 <= byte <= 0x9f:
            out += b"M-^" + bytes([byte - 0x40])
        else:
            out += bytes([byte])
    return out


class LocaleClient(Client):
    """The fixture's client, in the given locale."""
    def __init__(self, locale):
        real = subprocess.Popen

        def popen(args, **kwargs):
            kwargs["env"]["LC_ALL"] = locale
            return real(args, **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


class DumbOutput(unittest.TestCase):
    locale = UTF8_LOCALE

    def setUp(self):
        self.client = LocaleClient(self.locale)
        self.addCleanup(self.client.close)
        self.step = 0

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def commands(self, *commands):
        """Run commands and wait until they have run: a server line sent
        right after a command can otherwise be handled before it."""
        for command in commands:
            self.client.command(command)
        self.step += 1
        self.client.barrier(f"commands-{self.step}")

    def shown(self, lines):
        """Send server lines; return what the client printed for them."""
        c = self.client
        start = len(c.output)
        c.send(b"".join(line + b"\r\n" for line in lines))
        self.step += 1
        c.barrier(f"shown-{self.step}")
        return bytes(c.output[start:])

    def assert_inert(self, output):
        """Nothing but text, newlines and colour changes."""
        rest = SGR.sub(b"", output)
        for byte in sorted(set(rest)):
            self.assertFalse(byte < 0x20 and byte != 0x0a or byte == 0x7f,
                             (hex(byte), output[-1500:]))
        if self.locale == UTF8_LOCALE:
            # Above 0x7f only well-formed characters from U+00A0 up.
            text = rest.decode("utf-8")
            self.assertFalse([ch for ch in text if 0x80 <= ord(ch) <= 0x9f], output)
        else:
            self.assertFalse([b for b in rest if 0x80 <= b <= 0x9f], output)

    def test_hostile_names_and_text(self):
        # JOIN reads what follows a BEL as channel modes (an old server
        # extension), so a channel name here has none.
        chan = b"#c" + NAME.replace(b"\x07", b"")
        nick = b"n" + NAME
        self.commands("/set BEEP OFF")
        output = self.shown([
            b":bxreview!u@h JOIN :" + chan,
            b":test.local 332 bxreview " + chan + b" :topic" + HOSTILE,
            b":test.local 333 bxreview " + chan + b" " + nick + b" 1",
            b":" + nick + b"!u" + NAME + b"@h JOIN :" + chan,
            b":" + nick + b"!u@h PRIVMSG " + chan + b" :public" + HOSTILE,
            b":" + nick + b"!u@h PRIVMSG bxreview :private" + HOSTILE,
            b":" + nick + b"!u@h PRIVMSG bxreview :\x01ACTION act" + HOSTILE + b"\x01",
            b":" + nick + b"!u@h NOTICE bxreview :notice" + HOSTILE,
            b":" + nick + b"!u@h TOPIC " + chan + b" :newtopic" + HOSTILE,
            b":srv" + NAME + b".local NOTICE bxreview :from a server",
            b":test.local 401 bxreview " + nick + b" :No such nick" + HOSTILE,
            b":" + nick + b"!u@h PART " + chan + b" :part" + HOSTILE,
        ])
        self.assert_inert(output)
        # Every one of them was shown, with the controls made visible.
        utf8 = self.locale == UTF8_LOCALE
        name, text = cat_v(NAME, utf8), cat_v(HOSTILE, utf8)
        for shown in (b"#c" + name.replace(b"^G", b""), b"n" + name,
                      b"topic" + text, b"public" + text, b"private" + text, b"act" + text,
                      b"notice" + text, b"newtopic" + text, b"srv" + name,
                      b"No such nick" + text, b"part" + text):
            self.assertIn(shown, output)

    def test_text_and_colours_are_kept(self):
        c = self.client
        output = self.shown([b":peer!u@h PRIVMSG bxreview :<" + TEXT
                             + b"\x1b[1;31mred\x1b[0m>"])
        self.assert_inert(output)
        if self.locale == UTF8_LOCALE:
            self.assertIn(b"<" + TEXT + b"\x1b[1;31mred\x1b[0m>", output)
        else:
            # Outside UTF-8 a byte from 0x80 to 0x9f is a C1 control,
            # even where it would complete a UTF-8 character.
            self.assertIn(b"<" + cat_v(TEXT, False) + b"\x1b[1;31mred\x1b[0m>", output)
        self.commands("/set DISPLAY_ANSI OFF")
        output = self.shown([b":peer!u@h PRIVMSG bxreview :<\x1b[1;31mred\x1b[0m>"])
        self.assertIn(b"<red>", output)
        self.assertNotIn(b"\x1b", output)

    def test_bells_follow_beep(self):
        c = self.client
        line = b":peer!u@h PRIVMSG bxreview :<" + b"\x07" * 5 + b">"
        self.commands("/set BEEP_MAX 3")
        self.assertIn(b"<\x07\x07\x07^G^G>", self.shown([line]))
        self.commands("/set BEEP OFF")
        self.assertIn(b"<^G^G^G^G^G>", self.shown([line]))

    def test_script_output_routes(self):
        # A script that shows network text with /XECHO -R, -X or -Y
        # wrote it to stdout without going through add_to_screen();
        # /WINDOW ECHO went to the display code, which has no terminal
        # in dumb mode, and crashed the client.
        c = self.client
        utf8 = self.locale == UTF8_LOCALE
        self.commands("/set BEEP OFF")
        for command in ("xecho -R", "xecho -X 0", "xecho -Y 0", "window echo"):
            with self.subTest(command=command):
                self.commands(f"/on ^msg * {command} <$1->")
                output = self.shown([b":peer!u@h PRIVMSG bxreview :x" + HOSTILE])
                self.commands("/on ^msg -*")
                self.assert_inert(output)
                self.assertIn(b"<x" + cat_v(HOSTILE, utf8), output)


class DumbOutputC(DumbOutput):
    locale = "C"


if __name__ == "__main__":
    unittest.main(verbosity=2)
