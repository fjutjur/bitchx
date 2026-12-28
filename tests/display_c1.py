#!/usr/bin/env python3
"""C1 controls in network text must not reach a full-screen terminal.

Usage: python3 tests/display_c1.py /absolute/path/to/BitchX [utf-8 | c]
With a second argument, only in that locale.
Full-screen client on a PTY against an ephemeral loopback IRC server.
Bytes 0x80-0x9f are C1 controls on an 8-bit terminal (0x9d starts an
OSC, 0x90 a DCS, 0x9b a CSI), and U+0080-U+009F written in UTF-8 are
the same controls to a UTF-8 terminal.  None may reach the terminal from
a message, nick, channel name or topic, through the window, the status
line, the input line (pasted text), /LASTLOG, a redraw, the terminal
title, any DISPLAY_PC_CHARACTERS mode, MANGLE_INBOUND or a TRANSLATION
table.  Valid UTF-8 text and the CP437 artwork stay as they are.
"""
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

from compat import report, utf8_locale

binary = str(Path(sys.argv[1]).resolve())
UTF8_LOCALE = utf8_locale()
# Raw C1 (OSC with ST, DCS, CSI, NEL, APC) and the same written in UTF-8.
RAW = b"\x9d0;T\x9c\x90q\x9c\x9b6n\x85\x9f"
ENCODED = b"\xc2\x9d0;U\xc2\x9c\xc2\x9b6n\xc2\x85"
# A character that ends in 0x9b, one that ends in 0x9d, and U+00A0.
UTF8_TEXT = "śН ".encode()


class Session:
    def __init__(self, locale):
        self.utf8 = locale == UTF8_LOCALE
        self.temp = tempfile.TemporaryDirectory(prefix="bx-c1-")
        home = self.temp.name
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
                   LC_ALL=locale, STY="bitchx-regression")
        self.child = subprocess.Popen(
            [binary, "-A", "-q", "-n", "bxreview", f"127.0.0.1:{port}"],
            cwd=home, env=env, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True)
        os.close(slave)
        self.output = bytearray()
        self.wire = b""
        self.connection = None
        self.returncode = None
        try:
            # The first connection otherwise waits CONNECT_DELAY seconds.
            self.type("/set CONNECT_DELAY 0")
            self.connection, _ = self.listener.accept()
            self.type("/set CONNECT_DELAY 1")
            self.connection.setblocking(False)
            self.pump(lambda: b"USER " in self.wire)
            self.send(b":test.local 001 bxreview :Welcome\r\n"
                      b":test.local 004 bxreview test.local x iow ovbnt\r\n"
                      b":test.local 376 bxreview :End of MOTD\r\n")
            self.type("/set AUTO_RECONNECT OFF")
            self.type("/set XTERM_TITLE ON")
            self.type("/alias bxsync echo $toupper(sync-$0)")
            self.sync("ready")
        except BaseException:
            self.close()
            raise

    def pump(self, done, timeout=10):
        deadline = time.monotonic() + timeout
        fds = [self.master] + ([self.connection] if self.connection else [])
        while not done():
            if time.monotonic() > deadline:
                raise AssertionError(("timed out", bytes(self.output[-1500:])))
            for fd in select.select(fds, [], [], 0.1)[0]:
                if fd is self.master:
                    try:
                        self.output.extend(os.read(self.master, 65536))
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        raise AssertionError(("client exited", bytes(self.output[-1500:])))
                else:
                    data = self.connection.recv(65536)
                    if not data:
                        raise AssertionError("client closed the IRC link")
                    self.wire += data

    def send(self, data):
        self.connection.setblocking(True)
        self.connection.sendall(data)
        self.connection.setblocking(False)

    def type(self, line, end=b"\n"):
        os.write(self.master, (line.encode() if isinstance(line, str) else line) + end)

    def sync(self, marker):
        token = marker.encode()
        self.send(b"PING :" + token + b"\r\n")
        self.pump(lambda: b"PONG " in self.wire and token in self.wire.split(b"PONG ")[-1])
        self.type("/bxsync " + marker)
        expected = f"SYNC-{marker}".upper().encode()
        self.pump(lambda: expected in self.output)

    def settle(self, seconds=0.5):
        """Read what the terminal gets for a while (typed text has no
        reply to wait for)."""
        end = time.monotonic() + seconds
        try:
            self.pump(lambda: time.monotonic() > end, seconds + 5)
        except AssertionError:
            pass

    def close(self):
        try:
            if self.child.poll() is None:
                os.write(self.master, b"\x15/quit c1 regression complete\n")
                deadline = time.monotonic() + 5
                while self.child.poll() is None and time.monotonic() < deadline:
                    if select.select([self.master], [], [], 0.1)[0]:
                        try:
                            os.read(self.master, 65536)
                        except OSError:
                            break
            try:
                self.returncode = self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.returncode = self.child.wait()
        finally:
            if self.connection:
                self.connection.close()
            self.listener.close()
            os.close(self.master)
            self.temp.cleanup()


def check_edits(s):
    """Check what Enter sends, independently of terminal echo."""
    s.type("/bind ^B BACKWARD_CHARACTER")
    s.type("/bind ^F FORWARD_CHARACTER")
    s.type("/query lina")
    s.sync("edits")

    def check(keys, want):
        s.wire = b""
        s.type(keys)
        s.pump(lambda: b"PRIVMSG lina :" in s.wire and s.wire.endswith(b"\n"))
        assert b"PRIVMSG lina :" + want in s.wire.splitlines(), (keys, s.wire)

    check(b"Ax\x7fZ", b"AZ")
    check(b"A\xf8\x08Z", b"AZ")
    if not s.utf8:
        check(b"A\xc3\xb8\x7fZ", b"A\xc3Z")
        return
    for keys, want in (("Aø\x7fZ", "AZ"), ("A日\x08Z", "AZ"), ("A🙂\x7fZ", "AZ"),
                       ("Ae\u0301\x7fZ", "AeZ"), ("A日Z\x02\x7f", "AZ"),
                       ("A日Z\x01\x06\x04", "AZ"), ("A日Z\x02\x02ø", "Aø日Z"),
                       ("A日ø\x14", "Aø日"), ("A日Z\x01\x04", "日Z")):
        check(keys.encode(), want.encode())
    # A character may span reads. No cursor escape inside it before Enter.
    start = len(s.output)
    s.type(b"A\xe6", end=b"")
    s.settle(0.1)
    s.type(b"\x97\xa5", end=b"")
    s.settle()
    assert "日".encode() in s.output[start:], s.output[-200:]
    s.type(b"\x15", end=b"")
    s.type("/set INSERT_MODE OFF")
    s.sync("overwrite")
    for keys, want in (("A日Z\x01\x06ø", "AøZ"), ("AxZ\x01\x06日", "A日Z"),
                       ("A日Z\x01\x06x", "AxZ")):
        check(keys.encode(), want.encode())
    s.type("/set INSERT_MODE ON")
    check_capacity(s, check)
    check_script_bytes(s, check)


def check_capacity(s, check):
    """A quoted NUL must not hide the length of the line it is put in."""
    limit = 492     # INPUT_BUFFER_SIZE
    s.type("/bind ^G PARSE_COMMAND echo AT=$curpos()=$strlen($L)=")
    s.sync("capacity")
    for keys, line, cursor in (
            (b"\x0e\x00" + "日".encode() * 170, "日" * 164, 492),
            (b"\x0e\x00ABC\x02\x02" + "ø".encode() * 250,
             "A" + "ø" * 244 + "BC", 489)):
        line = line.encode()
        assert len(line) <= limit
        start = len(s.output)
        s.type(keys + b"\x07", end=b"")
        s.pump(lambda: re.search(rb"AT=\d+=\d+=", s.output[start:]))
        at = re.search(rb"AT=(\d+)=(\d+)=", s.output[start:]).groups()
        assert tuple(map(int, at)) == (cursor, len(line)), (keys[:9], at)
        s.wire = b""
        s.type(b"")
        s.pump(lambda: b"PRIVMSG lina :" in s.wire and s.wire.endswith(b"\n"))
        # The server's limit may cut the end of a message this long.
        sent = s.wire.split(b"PRIVMSG lina :")[1].split(b"\r\n")[0]
        assert len(sent) > 400 and line.startswith(sent), (len(sent), sent)
        s.sync("sent")
    # The NUL is dropped and what follows it is kept.
    check(b"A\x0e\x00Z", b"AZ")


def check_script_bytes(s, check):
    """An incomplete character from a script is on the line at once."""
    for commands, want in (
            (b"xtype -l caf\xe9;parsekey SEND_LINE", b"caf\xe9"),
            (b"xtype -l A\xe9;parsekey BACKSPACE;parsekey SEND_LINE", b"A"),
            (b"xtype -l AB\xe9;parsekey BACKWARD_CHARACTER;xtype -l Z;"
             b"parsekey SEND_LINE", b"ABZ\xe9"),
            (b"parsekey TYPE_TEXT caf\xe9;parsekey SEND_LINE", b"caf\xe9")):
        s.type(b"/bind ^G PARSE_COMMAND " + commands)
        s.sync("script")
        check(b"\x07", want)
    # A prompt that opens in the middle of a character saves the line whole.
    s.type('/on ^notice "peer *" input "more? " {echo PROMPT-$toupper(done)}')
    s.sync("prompt")
    start = len(s.output)
    s.type(b"caf\xe9", end=b"")
    s.settle(0.2)
    s.send(b":peer!u@h NOTICE bxreview :ask\r\n")
    s.pump(lambda: b"more?" in s.output[start:])
    s.type("yes")
    s.pump(lambda: b"PROMPT-DONE" in s.output[start:])
    check(b"", b"caf\xe9")
    s.type('/on ^notice -"peer *"')


def c1_reached(output, utf8):
    """C1 controls in what the terminal got, as (offset, text) pairs."""
    found = []
    if utf8:
        text = output.decode("utf-8", "surrogateescape")
        for i, ch in enumerate(text):
            code = ord(ch)
            if 0x80 <= code <= 0x9f or 0xdc80 <= code <= 0xdc9f:
                found.append((i, text[max(0, i - 20):i + 10]))
    else:
        for i, byte in enumerate(output):
            if 0x80 <= byte <= 0x9f:
                found.append((i, bytes(output[max(0, i - 20):i + 10])))
    return found


def check_draft(s):
    # The prompt takes six cells. ø日śe + combining acute + Z take six more.
    s.type("/set INPUT_PROMPT draft>")
    s.sync("draft")
    # Both accents on the 67th wide character should scroll off with it.
    scrolled = "日" * 67 + "\u0301\u0308" + "日" * 23 + "z"
    for line, visible, column in (("ø日śe\u0301Z", "ø日śe\u0301Z", 13),
                                  (scrolled, "\x1b[40;1H" + "日" * 23 + "z", 48),
                                  ("a\u009bZ", "a\ufffd[Z", 11)):
        s.type(line, end=b"")
        s.settle(0.1)
        start = len(s.output)
        s.type(b"\x0c", end=b"")
        s.settle()
        out = bytes(s.output[start:])
        # Decode the interrupted C2 before removing standout around '['.
        shown = re.sub(r"\x1b\[[0-9;]*m", "", out.decode("utf-8", "replace"))
        _, text, after = shown.rpartition(visible)
        moves = re.findall(r"\x1b\[(-?\d+);(-?\d+)H", after)
        if not text or not moves or tuple(map(int, moves[-1])) != (40, column):
            failures.append(("draft redraw", visible, column, out[-200:]))
        if c1_reached(out, True):
            failures.append(("encoded C1", out[-200:]))
        s.type(b"\x15", end=b"")
    s.sync("cleared")


def check_hidden_delete(s):
    s.type("/bind ^F FORWARD_CHARACTER")
    s.type('/input -noecho "secret>" echo LENGTH-$strlen($*)-END')
    s.pump(lambda: b"secret>" in s.output)
    start = len(s.output)
    # Home, forward twice, delete and backspace. Both refill the right edge.
    s.type(b"~" * 200 + b"\x01\x06\x06\x04\x08")
    s.sync("hidden")
    out = bytes(s.output[start:])
    assert b"LENGTH-198-END" in out, out[-500:]
    if b"~" in out:
        pos = out.index(b"~")
        failures.append(("hidden delete", out[pos - 40:pos + 100]))


def check_narrow(s):
    s.type("/set INPUT_PROMPT draft>")
    s.sync("narrow")
    start = len(s.output)
    s.type(b"abcdefghijk", end=b"")
    s.pump(lambda: b"\x1b[40;18H" in s.output[start:])
    start = len(s.output)
    fcntl.ioctl(s.master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 10, 0, 0))
    # ^L picks up the resize. ^U uses the saved prompt width directly.
    s.type(b"\x0c\x15abcdefghijk\x0c", end=b"")
    s.pump(lambda: b"k\x1b[K" in s.output[start:])
    s.settle()
    out = bytes(s.output[start:])
    columns = re.findall(rb"\x1b\[40;(-?\d+)H", out)
    if b";-" in out or not columns or not all(1 <= int(c) <= 10 for c in columns):
        failures.append(("narrow cursor", columns, out[-200:]))
    fcntl.ioctl(s.master, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    s.type(b"\x0c\x15", end=b"")
    s.sync("restored")


def exercise(session, tag):
    """Network text with C1 controls in every place it is shown."""
    s = session
    chan = b"#c" + RAW + ENCODED
    nick = b"n" + RAW + ENCODED
    s.send(b":bxreview!u@h JOIN :" + chan + b"\r\n"
           b":test.local 332 bxreview " + chan + b" :topic" + RAW + ENCODED + b"\r\n"
           b":" + nick + b"!u@h JOIN :" + chan + b"\r\n"
           b":" + nick + b"!u@h PRIVMSG " + chan + b" :public" + RAW + ENCODED + UTF8_TEXT + b"\r\n"
           b":" + nick + b"!u@h PRIVMSG bxreview :private" + RAW + ENCODED + b"\r\n"
           b":" + nick + b"!u@h TOPIC " + chan + b" :topic2" + RAW + ENCODED + b"\r\n"
           b":peer!u@h NOTICE bxreview :notice" + RAW + ENCODED + b"\r\n")
    s.sync(tag + "-text")
    # Text pasted into the input line, then cleared without running it.
    s.type(b"pasted" + RAW + ENCODED + UTF8_TEXT, end=b"")
    s.settle()
    s.type(b"\x15", end=b"")
    # Nick completion redraws the line in one go; E0 9B starts no valid
    # character, so its 9B is a C1 control.
    s.send(b":nq\xe0\x9b6n!u@h JOIN :" + chan + b"\r\n")
    s.sync(tag + "-completion")
    s.type(b"nq\t", end=b"")
    s.settle()
    s.type(b"\x15", end=b"")
    s.type("/lastlog 20")
    s.sync(tag + "-lastlog")
    # ^L redraws the screen from what is stored for each window.
    s.type(b"\x0c", end=b"")
    s.sync(tag + "-redraw")
    s.type("/window refnum 1")
    s.sync(tag + "-title")
    s.send(b":" + nick + b"!u@h PART " + chan + b"\r\n"
           b":bxreview!u@h PART " + chan + b"\r\n")
    s.sync(tag + "-parted")


failures = []
LOCALES = {"utf-8": UTF8_LOCALE, "c": "C"}
for locale in [LOCALES[name] for name in sys.argv[2:] or LOCALES]:
    utf8 = locale == UTF8_LOCALE
    settings = [("default", [])]
    settings += [(f"pc{mode}", [f"/set DISPLAY_PC_CHARACTERS {mode}"]) for mode in range(6)]
    settings += [("ansi-off", ["/set DISPLAY_ANSI OFF"]),
                 ("mangle", ["/set MANGLE_INBOUND ANSI"])]
    for name, commands in settings:
        session = Session(locale)
        try:
            start = len(session.output)
            for command in commands:
                session.type(command)
            session.sync("set")
            exercise(session, name)
            found = c1_reached(session.output, utf8)
            if found:
                failures.append((locale, name, found[:3]))
            if name == "default":
                check_edits(session)
                plain = bytes(session.output)
                if utf8:
                    check_draft(session)
                    # Whole characters pass, CP437 art is converted.
                    assert UTF8_TEXT in plain, "UTF-8 text was changed"
                    assert "∙φ∙".encode() in plain, "stock prefix changed"
                else:
                    assert b"\xf9\xed\xf9" in plain, "legacy stock prefix changed"
                check_hidden_delete(session)
                check_narrow(session)
        finally:
            session.close()
        assert session.returncode == 0, (locale, name, session.returncode)

    # The bundled tables are applied byte by byte as text goes out.  ASCII
    # (and most of the national ones) turns 0x80-0x9f into C0 controls,
    # so the 0x9b that ends U+015B in UTF-8 becomes ESC; NEXT turns 0xc9
    # into 0x82, a C1 control.
    table, text = ("ASCII", "\u015b".encode()) if utf8 else ("NEXT", b"\xc9")
    session = Session(locale)
    try:
        # Width as measured for the status line and prompt, of what the
        # table turns into "?" (U+4E2D is two columns wide).
        session.type("/on ^notice * eval echo PLEN-$printlen($1-)-END")
        session.type("/set TRANSLATION " + table)
        session.sync("table")
        if b"character table" in session.output:
            report("SKIP", f"{locale}: translation table {table} is not installed")
        else:
            start = len(session.output)
            session.send(b":peer!u@h PRIVMSG bxreview :tr" + text + b"x\r\n"
                         # A byte from 0x80 up indexes the table, not below it.
                         b":peer!u@h PRIVMSG bxreview :hi\xa3x\r\n")
            if utf8:
                session.send(b":peer!u@h NOTICE bxreview :" + "\u4e2d".encode() + b"\r\n")
            session.sync("translated")
            session.type(b"typed" + text + b"x", end=b"")
            session.settle()
            session.type(b"\x15", end=b"")
            session.sync("typed")
            shown = bytes(session.output[start:])
            found = c1_reached(shown, utf8)
            if found or b"tr?x" not in shown or (utf8 and b"PLEN-1-END" not in shown):
                failures.append((locale, "TRANSLATION " + table, found[:3],
                                 shown[shown.find(b"tr"):][:40]))
    finally:
        session.close()
    assert session.returncode == 0, (locale, "translation", session.returncode)
    print(f"{locale}: checked {len(settings) + 1} configurations")

assert not failures, "\n".join(repr(f) for f in failures)
print("no C1 control from network text reached the terminal PASS")
