#!/usr/bin/env python3
"""Loopback check that /DCC FTP stores a retrieved file completely or says
that it could not.  Run through dcc_receive_integrity.sh, which builds the
write-fault preload."""
import os
import socket
import threading
import time

from network_regression import Client  # consumes binary path


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, (needle, c.output[-1500:].decode(errors="replace"))
        time.sleep(0.02)


class FtpServer(threading.Thread):
    """Just enough of an FTP server for one login and one RETR."""

    def __init__(self, payload):
        super().__init__(daemon=True)
        self.payload = payload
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
                assert data_address[0] == '127.0.0.1', data_address
                control.sendall(b'200 PORT ok\r\n')
            elif verb == b'retr':
                data = socket.create_connection(data_address, timeout=8)
                name = line.split()[1]
                control.sendall(b'150 Opening BINARY mode data connection for '
                                + name + b' (%d bytes).\r\n' % len(self.payload))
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


def check(name, fault=None):
    if fault:
        os.environ['BX_TEST_WRITE_FAULT'] = fault
        os.environ['LD_PRELOAD'] = os.environ['BX_TEST_PRELOAD']
    else:
        os.environ.pop('BX_TEST_WRITE_FAULT', None)
        os.environ.pop('LD_PRELOAD', None)
    server = FtpServer(b'abc')
    server.start()
    c = Client()
    try:
        c.command('/set DCC_DLDIR ' + str(c.path))
        c.command(f'/dcc ftp 127.0.0.1 tester secret -p {server.port}')
        wait_output(c, b'logged in')
        c.barrier('login')
        c.command('/msg -127.0.0.1 get ' + name)
        assert server.retrieved.wait(8), (server.error, c.output[-1500:])
        c.barrier('after-transfer')
        assert server.error is None, server.error
        assert server.data_closed_by_client
        data = (c.path / name).read_bytes()
        failed = b'write to local file failed' in c.output
        if fault in ('zero', 'enospc'):
            # Nothing could be stored, and the user is told so.
            assert data == b'' and failed, (name, data, c.output[-1500:])
        else:
            # A short or interrupted write is finished, not dropped.
            assert data == b'abc' and not failed, (name, data, c.output[-1500:])
        print(name, 'PASS', flush=True)
    finally:
        c.close()
        assert c.process.returncode == 0, c.output[-2500:]
        assert b'ERROR: AddressSanitizer' not in c.output
        assert b'runtime error:' not in c.output


check('ftp-normal.bin')
check('ftp-short.bin', fault='short')
check('ftp-eintr.bin', fault='eintr')
check('ftp-zero.bin', fault='zero')
check('ftp-full.bin', fault='enospc')
