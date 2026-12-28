#!/usr/bin/env python3
"""Offline PTY regression for legacy art and UTF-8 terminal output."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

from compat import require, utf8_locale

binary = str(Path(sys.argv[1]).resolve())
unicode_text = 'ś ě æøå ┌─┐ 日本語'.encode()
utf8 = utf8_locale()
for locale in (utf8, 'C'):
    with tempfile.TemporaryDirectory(prefix='bx-native-display-') as directory:
        home = Path(directory)
        (home / 'display.bx').write_bytes(
            b'set DISPLAY OFF\nset DISPLAY ON\nfset WHOIS_HEADER\nfset ACTION\n'
            b'fset NAMES_BANNER CUSTOM[' + unicode_text + b']ENDCUSTOM\n'
            b'set DISPLAY_ANSI OFF\nfset NAMES_BANNER\n'
            b'set DISPLAY_ANSI ON\nfset NAMES_BANNER\n'
            b'echo UCHECK[' + unicode_text + b']ENDU\n' +
            b''.join(('info %d\n' % i).encode() for i in range(18)) +
            b'echo DISPLAY-FINISHED\n')
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 40, 160, 0, 0))
        env = {k: v for k, v in os.environ.items() if not k.startswith('IRC')}
        env.update(HOME=directory, IRCLIB=directory, IRCPATH=directory,
                   TERM='xterm', LC_ALL=locale)
        child = subprocess.Popen([binary, '-N', '-q', '-n', 'bxdisplay', '127.0.0.1:1'],
                                 cwd=directory, env=env, stdin=slave, stdout=slave,
                                 stderr=slave, start_new_session=True)
        os.close(slave)
        output = bytearray()

        def read_until(marker, timeout=10):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if marker and marker in output:
                    return
                if select.select([master], [], [], 0.1)[0]:
                    try:
                        data = os.read(master, 65536)
                    except OSError as error:
                        if error.errno != errno.EIO:
                            raise
                        break
                    if not data:
                        break
                    output.extend(data)
            if marker:
                raise AssertionError(('missing marker', marker, bytes(output[-2000:])))

        try:
            read_until(None, 1)
            os.write(master, b'/load display.bx\n')
            read_until(b'DISPLAY-FINISHED')
            plain = re.sub(rb'\x1b(?:\[[0-?]*[ -/]*[@-~]|[()][A-Za-z0-9]|[=>E])', b'', output)
            if locale == utf8:
                require('∙φ∙'.encode() in plain, 'stock prefix was not converted')
                require('┌─'.encode() in plain, 'native WHOIS drawing was not converted')
                require('▄'.encode() in plain, 'native artwork was not converted')
                require(b'UCHECK[' + unicode_text + b']ENDU' in plain)
                if plain.count(b'CUSTOM[' + unicode_text + b']ENDCUSTOM') < 3:
                    raise AssertionError(re.findall(rb'.{0,40}CUSTOM.{0,150}', plain))
                output.decode('utf-8')
            else:
                require(b'\xf9\xed\xf9' in plain, 'legacy stock prefix changed')
                require(b'\xda\xc4' in plain, 'legacy WHOIS drawing changed')
                require(b'\xdc' in plain, 'legacy artwork changed')
            os.write(master, b'/quit display regression complete\n')
            read_until(None, 1)
            child.wait(timeout=5)
            require(child.returncode == 0, child.returncode)
            print(locale + ': legacy art, terminal output and clean exit PASS')
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
            os.close(master)
