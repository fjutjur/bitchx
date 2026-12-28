#!/usr/bin/env python3
"""Loopback check that /DCC FTP stores a retrieved file completely or says
that it could not.  Run through dcc_receive_integrity.sh, which builds the
write-fault preload."""
import os
import re
import socket
import threading
import time

from compat import require
from network_regression import Client  # consumes binary path


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        if c.process.poll() is not None:
            raise AssertionError(c.output[-2500:])
        if time.monotonic() >= end:
            raise AssertionError((needle, c.output[-1500:].decode(errors="replace")))
        time.sleep(0.02)


class FtpServer(threading.Thread):
    """Just enough of an FTP server for one login and one RETR."""

    def __init__(self, payload, advertised_size=None):
        super().__init__(daemon=True)
        self.payload = payload
        self.advertised_size = len(payload) if advertised_size is None else advertised_size
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.seen = []
        self.data_closed_by_client = False
        self.retrieved = threading.Event()
        self.error = None

    def run(self):
        try:
            self.serve()
        except Exception as exc:  # reported by the main thread
            self.error = exc

    def serve(self):
        control, _ = self.listener.accept()
        control.settimeout(8)
        reader = control.makefile('rb')
        control.sendall(b'220 test FTP ready\r\n')
        data_address = None
        while True:
            line = reader.readline()
            if not line:
                return
            self.seen.append(line.strip())
            verb = line.split()[0].lower()
            if verb == b'user':
                control.sendall(b'331 password please\r\n')
            elif verb == b'pass':
                control.sendall(b'230 logged in\r\n')
            elif verb == b'type':
                control.sendall(b'200 type set\r\n')
            elif verb == b'port':
                n = [int(x) for x in line.split()[1].split(b',')]
                data_address = ('.'.join(map(str, n[:4])), n[4] * 256 + n[5])
                require(data_address[0] == '127.0.0.1', data_address)
                control.sendall(b'200 PORT ok\r\n')
            elif verb == b'retr':
                data = socket.create_connection(data_address, timeout=8)
                name = line.split()[1]
                control.sendall(b'150 Opening BINARY mode data connection for '
                                + name + b' (%d bytes).\r\n' % self.advertised_size)
                data.sendall(self.payload)
                data.shutdown(socket.SHUT_WR)
                # The client closes the data connection when it is done
                # with the file, whether it stored it or gave up.
                self.data_closed_by_client = data.recv(16) == b''
                data.close()
                control.sendall(b'226 Transfer complete\r\n')
                self.retrieved.set()
            elif verb == b'quit':
                return


def check(name, fault=None, advertised_size=None):
    if fault:
        os.environ['BX_TEST_WRITE_FAULT'] = fault
        os.environ['LD_PRELOAD'] = os.environ['BX_TEST_PRELOAD']
    else:
        os.environ.pop('BX_TEST_WRITE_FAULT', None)
        os.environ.pop('LD_PRELOAD', None)
    server = FtpServer(b'abc', advertised_size)
    server.start()
    c = Client()
    try:
        c.command('/set DCC_DLDIR ' + str(c.path))
        c.command(f'/dcc ftp 127.0.0.1 tester secret -p {server.port}')
        wait_output(c, b'logged in')
        c.barrier('login')
        c.command('/msg -127.0.0.1 get ' + name)
        if not server.retrieved.wait(8):
            raise AssertionError((server.error, c.output[-1500:]))
        c.barrier('after-transfer')
        require(server.error is None, server.error)
        require(server.data_closed_by_client)
        data = (c.path / name).read_bytes()
        failed = b'write to local file failed' in c.output
        if fault in ('zero', 'enospc'):
            # Nothing could be stored, and the user is told so.
            if not (data == b'' and failed):
                raise AssertionError((name, data, c.output[-1500:]))
        else:
            # A short or interrupted write is finished, not dropped.
            if not (data == b'abc' and not failed):
                raise AssertionError((name, data, c.output[-1500:]))
        print(name, 'PASS', flush=True)
    finally:
        c.close()
        if c.process.returncode != 0:
            raise AssertionError(c.output[-2500:])
        require(b'ERROR: AddressSanitizer' not in c.output)
        require(b'runtime error:' not in c.output)


def check_hook_reuse():
    """The failure line can run a WINDOW hook while the download is being
    dropped.  A hook that closes the download and opens sockets gets the
    descriptor numbers the download had; none of its sockets may be closed
    when the hook returns."""
    os.environ['BX_TEST_WRITE_FAULT'] = 'enospc'
    os.environ['LD_PRELOAD'] = os.environ['BX_TEST_PRELOAD']
    server = FtpServer(b'abc')
    server.start()
    others = socket.socket()
    others.bind(('127.0.0.1', 0))
    others.listen(4)
    others.settimeout(8)
    port = others.getsockname()[1]
    peers = []
    c = Client()
    try:
        c.command('/set DCC_DLDIR ' + str(c.path))
        opens = ' '.join([f'$opensocket(127.0.0.1 {port})'] * 3)
        c.command('/^on ^WINDOW "*write to local file failed*" '
                  '{dcc close ftpget 127.0.0.1;echo HOOK-FDS ' + opens + '}')
        c.command(f'/dcc ftp 127.0.0.1 tester secret -p {server.port}')
        wait_output(c, b'logged in')
        c.barrier('hook-login')
        c.command('/msg -127.0.0.1 get ftp-hook.bin')
        if not server.retrieved.wait(8):
            raise AssertionError((server.error, c.output[-1500:]))
        wait_output(c, b'HOOK-FDS')
        c.barrier('hook-ran')
        require(server.error is None, server.error)
        require(server.data_closed_by_client)
        require((c.path / 'ftp-hook.bin').read_bytes() == b'')
        if c.output.count(b'HOOK-FDS') != 1:
            raise AssertionError(c.output[-1500:])
        fds = re.search(rb'HOOK-FDS (-?\d+) (-?\d+) (-?\d+)', c.output)
        if not fds:
            raise AssertionError(c.output[-1500:])
        fds = [int(fd) for fd in fds.groups()]
        require(min(fds) > 0, fds)
        for _ in fds:
            peer, _ = others.accept()
            peer.settimeout(0.5)
            peers.append(peer)
        # Still open: nothing arrives and nothing ends.
        for peer in peers:
            try:
                data = peer.recv(1)
            except socket.timeout:
                continue
            raise AssertionError(('a socket the hook opened was closed', fds, data))
        # And each is still the client's to close.
        for fd in fds:
            c.command(f'/eval echo CLOSED $closesocket({fd})')
        c.barrier('hook-closed')
        for peer in peers:
            peer.settimeout(8)
            require(peer.recv(1) == b'', fds)
        print('ftp-hook.bin PASS', flush=True)
    finally:
        for peer in peers:
            peer.close()
        others.close()
        c.close()
        if c.process.returncode != 0:
            raise AssertionError(c.output[-2500:])
        require(b'ERROR: AddressSanitizer' not in c.output)
        require(b'runtime error:' not in c.output)


check('ftp-normal.bin')
# A size too large for the status display must still allow retrieval to EOF.
check('ftp-large.bin', advertised_size=1 << 32)
check('ftp-short.bin', fault='short')
check('ftp-eintr.bin', fault='eintr')
check('ftp-zero.bin', fault='zero')
check('ftp-full.bin', fault='enospc')
check_hook_reuse()
