#!/usr/bin/env python3
"""Bounded loopback checks of DCC completion and local-write accounting."""
import os
from pathlib import Path
import socket
import struct
import sys
import time

observe = '--observe-old' in sys.argv
if observe:
    sys.argv.remove('--observe-old')
from compat import require
from network_regression import Client  # consumes binary path


def check(name, size, payload, prefix=b'', fault=None):
    if fault:
        os.environ['BX_TEST_WRITE_FAULT'] = fault
        os.environ['LD_PRELOAD'] = os.environ['BX_TEST_PRELOAD']
    else:
        os.environ.pop('BX_TEST_WRITE_FAULT', None)
        os.environ.pop('LD_PRELOAD', None)
    c = Client()
    listener = socket.socket()
    peer = None
    try:
        c.command('/set DCC_DLDIR ' + str(c.path))
        c.command('/on ^DCC_LOST * {echo DCC-FINAL $*}')
        c.command('/set DCC_AUTORENAME OFF')
        c.command('/set DCC_AUTORESUME ON')
        if prefix:
            c.command('/set DCC_AUTOGET ON')
            (c.path / name).write_bytes(prefix)
        c.barrier('settings')
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(3)
        port = listener.getsockname()[1]
        size_field = '' if size is None else ' ' + str(size)
        c.send(f':peer!u@h PRIVMSG bxreview :\x01DCC SEND {name} 2130706433 {port}{size_field}\x01\r\n'.encode())
        if prefix:
            line = c.wait_wire(lambda l:b'DCC RESUME ' in l)
            require(f'{port} {len(prefix)}'.encode() in line)
            c.send(f':peer!u@h PRIVMSG bxreview :\x01DCC ACCEPT {name} {port} {len(prefix)}\x01\r\n'.encode())
        else:
            c.barrier('offer')
            c.command('/dcc get peer ' + name)
        peer, _ = listener.accept()
        peer.settimeout(3)
        if payload:
            peer.sendall(payload)
        peer.shutdown(socket.SHUT_WR)
        ack = b''
        while True:
            block = peer.recv(64)
            if not block:
                break
            ack += block
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if any(s in c.output for s in (b'DCC-FINAL peer', b'incomplete transfer', b'write to local file failed')):
                break
            time.sleep(0.02)
        c.barrier('after-transfer')
        data = (c.path / name).read_bytes()
        complete = b'DCC-FINAL peer' in c.output and b'TRANSFER COMPLETE' in c.output
        if observe:
            print(name, 'stored', len(data), 'ACK', ack.hex(), 'complete', complete, flush=True)
            if name == 'early.bin':
                require(data == b'abc' and complete)
            if fault == 'short':
                require(data == b'ab' and ack == struct.pack('!I', 3) and complete)
        else:
            if fault in ('zero', 'enospc'):
                require(data == prefix and not ack and not complete, (name, data, ack, complete))
                require(b'write to local file failed' in c.output)
            else:
                require(data == prefix + payload, (name, data))
                expected = struct.pack('!I', len(payload)) if payload else b''
                require(ack == expected, (name, ack, expected))
                partial = bool(size and len(data) < size)
                if complete != (not partial):
                    raise AssertionError((name, complete, c.output[-1800:]))
                if partial:
                    require(b'incomplete transfer' in c.output)
            print(name, 'PASS', flush=True)
        start = len(c.output)
        c.command('/dcc list')
        c.barrier('cleaned-up')
        require(name.encode() not in c.output[start:], 'transfer remained active')
    finally:
        if peer: peer.close()
        listener.close()
        c.close()
        if c.process.returncode != 0:
            raise AssertionError(c.output[-2500:])
        require(b'ERROR: AddressSanitizer' not in c.output)
        require(b'runtime error:' not in c.output)

check('early.bin', 10, b'abc')
check('short.bin', 3, b'abc', fault='short')
if not observe:
    check('normal.bin', 3, b'abc')
    check('empty-partial.bin', 3, b'')
    check('unknown.bin', None, b'abc')
    check('zero-size.bin', 0, b'abc')
    check('empty.bin', 0, b'')
    check('resume-short.bin', 10, b'abc', prefix=b'old')
    check('resume-full.bin', 6, b'abc', prefix=b'old')
    check('eintr.bin', 3, b'abc', fault='eintr')
    check('zero-write.bin', 3, b'abc', fault='zero')
    check('disk-full.bin', 3, b'abc', fault='enospc')
