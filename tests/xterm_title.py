#!/usr/bin/env python3
"""Terminal title must not carry control bytes taken from the network.

Usage: python3 tests/xterm_title.py /absolute/path/to/BitchX
Full-screen client on a PTY against an ephemeral loopback IRC server.
The dumb-mode fixtures cannot reach this path: without a terminal the
client emits no terminal sequences at all.
"""
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

from compat import report, require, utf8_locale

binary = str(Path(sys.argv[1]).resolve())
# C.UTF-8 where it exists, else en_US.UTF-8.  The other locale used, C,
# is never a UTF-8 one.
UTF8_LOCALE = utf8_locale()
OPENER = b'\x1b]'
# BEL would close the title; what follows it would then be read by the
# terminal as a second title and a device status report request, given as
# 7-bit CSI, 8-bit CSI and UTF-8 encoded C1, then DEL and a 7-bit ST.
SERVER = b'irc\x07\x1b]2;INJECTED\x07\x1b[6n\x9b6n\xc2\x9b6n\x7f\x1b\\.local'
SERVER_CLEAN = b'irc]2;INJECTED6n6n\\.local'
# U+015B ends in byte 0x9b; "$<5/>" is terminfo padding syntax.
UTF8_CHANNEL = '#\u015bw\u00eft-\u65e5\u672c\u8a9e-$<5/>x'.encode()
# A truncated character, an overlong form, a stray continuation byte, a
# lead byte past U+10FFFF and a surrogate.
MALFORMED = b'#mal\xe2\x82-\xc0\xaf-\x80-\xf5\x80\x80\x80-\xed\xa0\x80-end'
# 8-bit ST and OSC, and a 7-bit ST.
RAW_ST = b'#st\x9c\x1b\\x\x9d0;t\x9c'


class Session:
    def __init__(self, locale, server_name):
        self.utf8 = locale == UTF8_LOCALE
        self.temp = tempfile.TemporaryDirectory(prefix='bx-title-')
        home = self.temp.name
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        port = self.listener.getsockname()[1]
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 160, 0, 0))
        env = {k: v for k, v in os.environ.items()
               if not k.startswith('IRC') and k not in ('DISPLAY', 'STY')}
        # The title is only written when the client believes it runs
        # inside screen or X.
        env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM='xterm',
                   LC_ALL=locale, STY='bitchx-regression')
        self.child = subprocess.Popen(
            [binary, '-A', '-q', '-n', 'bxreview', f'127.0.0.1:{port}'],
            cwd=home, env=env, stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True)
        os.close(slave)
        self.output = bytearray()
        self.wire = b''
        self.connection = None
        try:
            # The first connection otherwise waits CONNECT_DELAY seconds.
            self.type('/set CONNECT_DELAY 0')
            self.connection, _ = self.listener.accept()
            self.type('/set CONNECT_DELAY 1')
            self.connection.setblocking(False)
            self.pump(lambda: b'USER ' in self.wire)
            self.send(b':test.local 001 bxreview :Welcome\r\n'
                      b':test.local 004 bxreview ' + server_name +
                      b' test-1 iow ovbnt\r\n'
                      b':test.local 376 bxreview :End of MOTD\r\n')
            self.type('/set AUTO_RECONNECT OFF')
            self.type('/set XTERM_TITLE ON')
            # Defined before any /SET TRANSLATION: a table may also rewrite
            # typed input, and SWEDISH turns "$" into another character.
            self.type('/alias bxsync echo $toupper(sync-$0)')
            self.sync('ready')
        except BaseException:
            self.close()
            raise

    def pump(self, done, timeout=10):
        """Drain the terminal and the IRC socket until done() holds."""
        deadline = time.monotonic() + timeout
        fds = [self.master] + ([self.connection] if self.connection else [])
        while not done():
            if time.monotonic() > deadline:
                raise AssertionError(('timed out', bytes(self.output[-1500:]),
                                      self.wire[-300:]))
            for fd in select.select(fds, [], [], 0.1)[0]:
                if fd is self.master:
                    try:
                        self.output.extend(os.read(self.master, 65536))
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        raise AssertionError(('client exited',
                                              bytes(self.output[-1500:])))
                else:
                    data = self.connection.recv(65536)
                    if not data:
                        raise AssertionError('client closed the IRC link')
                    self.wire += data

    def send(self, data):
        self.connection.setblocking(True)
        self.connection.sendall(data)
        self.connection.setblocking(False)

    def type(self, line):
        os.write(self.master, line.encode() + b'\n')

    def sync(self, marker):
        """Server lines sent so far are processed and their output read."""
        token = marker.encode()
        self.send(b'PING :' + token + b'\r\n')
        self.pump(lambda: b'PONG ' in self.wire and
                  token in self.wire.split(b'PONG ')[-1])
        # The input line is drawn on the terminal as it is typed.  The
        # client prints the token upper-cased (see the alias), so what was
        # typed can never be taken for it.
        require(marker == marker.lower(), marker)
        self.type('/bxsync ' + marker)
        expected = f'SYNC-{marker}'.upper().encode()
        self.pump(lambda: expected in self.output)

    def join(self, channel, marker):
        self.send(b':bxreview!u@h JOIN :' + channel + b'\r\n')
        self.sync(marker)
        # A window command writes one more title once the join is done.
        self.type('/window refnum 1')
        self.sync(marker + '-title')
        return titles(bytes(self.output), self.utf8)

    def close(self):
        try:
            if self.child.poll() is None:
                os.write(self.master, b'/quit title regression complete\n')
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


def titles(output, utf8):
    """Every OSC opener in the output must start a title that holds no
    control byte and is closed by BEL.  Returns the title texts."""
    found = []
    start = output.find(OPENER)
    while start >= 0:
        end = start + len(OPENER)
        while end < len(output) and output[end] >= 0x20 and output[end] != 0x7f \
                and (utf8 or not 0x80 <= output[end] <= 0x9f):
            end += 1
        context = output[start:end + 8]
        require(end < len(output), ('title not terminated', context))
        require(output[end] == 0x07, ('control byte in title', context))
        title = output[start + len(OPENER):end]
        require(title.startswith(b'2;BitchX'), title)
        title = title[2:]
        if utf8:
            # Strict: no stray, truncated or overlong sequence.
            try:
                text = title.decode('utf-8')
            except UnicodeDecodeError as error:
                raise AssertionError(('malformed UTF-8 in title', title)) from error
            require(not [c for c in text if 0x7f <= ord(c) <= 0x9f], title)
        found.append(title)
        start = output.find(OPENER, end)
    require(found, 'no title was written')
    return found


def expect(found, ending):
    if not found[-1].endswith(ending):
        raise AssertionError((found[-1], ending))


for locale in (UTF8_LOCALE, 'C'):
    utf8 = locale == UTF8_LOCALE

    def c1_free(name):
        """What a name keeps when this locale is not UTF-8."""
        return bytes(b for b in name if not 0x80 <= b <= 0x9f)

    session = Session(locale, b'test.local')
    try:
        expect(session.join(b'#bitchx', 'plain'), b' bxreview on test.local:#bitchx')
        expect(session.join(b'#esc\x1b]2;INJECTED\x1b\\\x9b6n', 'esc'),
               b':#esc]2;INJECTED\\6n')
        # Not a UTF-8 terminal: every C1-range byte goes, even inside what
        # would be a UTF-8 character; the rest is kept.
        expect(session.join(UTF8_CHANNEL, 'utf8'),
               b':' + (UTF8_CHANNEL if utf8 else c1_free(UTF8_CHANNEL)))
        # A UTF-8 terminal gets nothing that is not a whole character.
        expect(session.join(MALFORMED, 'malformed'),
               b':#mal-----end' if utf8 else b':' + c1_free(MALFORMED))
        expect(session.join(RAW_ST, 'st'), b':#st\\x0;t')

        # A title format: its colour codes go, and so does what the
        # channel name tries to add.
        session.type('/fset XTERM_TITLE %R$0%n [$1] %B$2%n')
        expect(session.join(b'#fmt\x1b[6nx\x9b6n', 'format'), b' [bxreview] #fmtx6n')

        # Longer than the title buffer.  The cut must not leave the title
        # open, nor half a character in it; three paddings so that one of
        # them cuts inside a character whatever the version string is.
        wide = '#' + '\u65e5' * 150
        for pad in ('', 'x', 'xx'):
            session.type('/fset XTERM_TITLE ' + pad + '$2' * 12)
            found = session.join(wide.encode(), 'long' + pad)
            if not (len(found[-1]) > (1900 if utf8 else 1300)):
                raise AssertionError(len(found[-1]))
    finally:
        session.close()
    require(session.returncode == 0, session.returncode)

    session = Session(locale, SERVER)
    try:
        # Outside UTF-8 the lead byte 0xc2 is an ordinary character.
        clean = SERVER_CLEAN if utf8 else SERVER_CLEAN.replace(b'6n6n', b'6n\xc26n')
        expect(session.join(b'#bitchx', 'server'), b' bxreview on ' + clean + b':#bitchx')
    finally:
        session.close()
    require(session.returncode == 0, session.returncode)

    # /SET TRANSLATION rewrites bytes on their way to the terminal.  The
    # bundled CP437 table turns 0xa3 and 0xa2 into ST and CSI; SWEDISH
    # turns "]" into ")", which must not happen to the sequence itself.
    # 0xfa and 0xf3 become 0xa3 and 0xa2: applying the table a second time
    # after the text is cleaned would make controls of those as well.
    # The last case has a title format with colours: their "[" must not
    # be rewritten before the sequences are recognised and removed.
    for table, colours, channel, ending in (
            ('CP437', False, b'#tr\xa3\xa26n\xfa\xf3',
             b':#tr6n' + (b'' if utf8 else b'\xa3\xa2')),
            ('SWEDISH', False, b'#tr[x]', b':#tr(x)'),
            ('SWEDISH', True, b'#tr[x]', b' (bxreview) #tr(x)')):
        session = Session(locale, b'test.local')
        try:
            if colours:
                session.type('/fset XTERM_TITLE %R$0%n [$1] %B$2%n')
            session.type('/set TRANSLATION ' + table)
            session.sync('table')
            # The tables are read from the compiled-in install path.
            installed = b'character table' not in session.output
            if installed:
                expect(session.join(channel, 'translated'), ending)
        finally:
            session.close()
        require(session.returncode == 0, session.returncode)
        if not installed:
            report('SKIP', f'{locale}: translation table {table} is not installed'
                   + (' (title format with colours)' if colours else ''))
    print(locale + ': terminal title carries no control bytes PASS')

# Without a terminal (-d) no title sequence is written at all.
with tempfile.TemporaryDirectory(prefix='bx-title-') as home:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith('IRC') and k != 'DISPLAY'}
    env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM='xterm',
               LC_ALL=UTF8_LOCALE, STY='bitchx-regression')
    result = subprocess.run(
        [binary, '-d', '-N', '-q', '-n', 'bxreview', '127.0.0.1:1'], cwd=home,
        env=env, input=b'/set XTERM_TITLE ON\n/window refnum 1\n/nick bxother\n'
        b'/echo DUMB-FINISHED\n/quit\n', stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=20)
    require(result.returncode == 0, result.returncode)
    if b'DUMB-FINISHED' not in result.stdout:
        raise AssertionError(result.stdout[-500:])
    if OPENER in result.stdout:
        raise AssertionError(result.stdout[-500:])
    print('dumb mode: no terminal title PASS')
