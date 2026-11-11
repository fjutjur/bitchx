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
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

binary = str(Path(sys.argv[1]).resolve())
OSC = re.compile(rb'\x1b\]2;([^\x07]*)\x07')
# BEL would close the title; what follows it would then be read by the
# terminal as a second title and a device status report request, given as
# 7-bit CSI, 8-bit CSI and UTF-8 encoded C1, then DEL and a 7-bit ST.
SERVER = b'irc\x07\x1b]2;INJECTED\x07\x1b[6n\x9b6n\xc2\x9b6n\x7f\x1b\\.local'
SERVER_CLEAN = b'irc]2;INJECTED6n6n\\.local'
# U+015B ends in byte 0x9b; "$<5/>" is terminfo padding syntax.
UTF8_CHANNEL = '#śwït-日本語-$<5/>x'.encode()


class Session:
    def __init__(self, locale, server_name):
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
            self.connection, _ = self.listener.accept()
            self.connection.setblocking(False)
            self.pump(lambda: b'USER ' in self.wire)
            self.send(b':test.local 001 bxreview :Welcome\r\n'
                      b':test.local 004 bxreview ' + server_name +
                      b' test-1 iow ovbnt\r\n'
                      b':test.local 376 bxreview :End of MOTD\r\n')
            self.type('/set AUTO_RECONNECT OFF')
            self.type('/set XTERM_TITLE ON')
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
        self.type('/echo SYNC-' + marker)
        self.pump(lambda: b'SYNC-' + token in self.output)

    def join(self, channel, marker):
        self.send(b':bxreview!u@h JOIN :' + channel + b'\r\n')
        self.sync(marker)
        # A window command writes one more title once the join is done.
        self.type('/window refnum 1')
        self.sync(marker + '-title')
        return OSC.findall(bytes(self.output))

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


def check_clean(titles, utf8):
    assert titles, 'no title was written'
    for title in titles:
        assert title.startswith(b'BitchX'), title
        if utf8:
            points = [ord(ch) for ch in title.decode('utf-8', 'replace')]
            assert 0xfffd not in points, title
        else:
            points = list(title)
        assert not [p for p in points if p < 0x20 or 0x7f <= p <= 0x9f], title


for locale in ('C.UTF-8', 'C'):
    utf8 = locale == 'C.UTF-8'

    session = Session(locale, b'test.local')
    try:
        titles = session.join(b'#bitchx', 'plain')
        check_clean(titles, utf8)
        assert titles[-1].endswith(b' bxreview on test.local:#bitchx'), titles[-1]
        titles = session.join(b'#esc\x1b]2;INJECTED\x1b\\\x9b6n', 'esc')
        check_clean(titles, utf8)
        assert titles[-1].endswith(b':#esc]2;INJECTED\\6n'), titles[-1]
        titles = session.join(UTF8_CHANNEL, 'utf8')
        check_clean(titles, utf8)
        if utf8:
            assert titles[-1].endswith(b':' + UTF8_CHANNEL), titles[-1]
        else:
            # Not a UTF-8 terminal: every C1-range byte goes, even inside
            # what would be a UTF-8 character; the rest is kept.
            kept = bytes(b for b in UTF8_CHANNEL if not 0x80 <= b <= 0x9f)
            assert titles[-1].endswith(b':' + kept), titles[-1]
    finally:
        session.close()
    assert session.returncode == 0, session.returncode

    session = Session(locale, SERVER)
    try:
        titles = session.join(b'#bitchx', 'server')
        check_clean(titles, utf8)
        # Outside UTF-8 the lead byte 0xc2 is an ordinary character.
        clean = SERVER_CLEAN if utf8 else SERVER_CLEAN.replace(b'6n6n', b'6n\xc26n')
        assert titles[-1].endswith(b' bxreview on ' + clean + b':#bitchx'), titles[-1]
    finally:
        session.close()
    assert session.returncode == 0, session.returncode
    print(locale + ': terminal title carries no control bytes PASS')
