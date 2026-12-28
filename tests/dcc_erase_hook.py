#!/usr/bin/env python3
"""A WINDOW hook may close a GET while its failure diagnostic is printed."""
import socket
import time

from compat import require
from network_regression import Client  # consumes the binary path

c = Client()
listener = socket.socket()
peer = None
try:
    c.command('/set DCC_DLDIR ' + str(c.path))
    c.command('/set DCC_AUTOGET OFF')
    c.command('/on ^WINDOW "*incomplete transfer*" {dcc close get peer hook.bin;echo HOOK-RAN}')
    c.command('/on ^DCC_LOST "*USER ABORTED CONNECTION*" {echo HOOK-CLOSED}')
    c.barrier('hook-ready')

    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    listener.settimeout(3)
    port = listener.getsockname()[1]
    c.send(f':peer!u@h PRIVMSG bxreview :\x01DCC SEND hook.bin 2130706433 {port} 10\x01\r\n'.encode())
    c.barrier('offer-first')
    c.command('/dcc get peer hook.bin')
    peer, _ = listener.accept()
    peer.settimeout(3)
    peer.sendall(b'abc')
    peer.shutdown(socket.SHUT_WR)
    ack = b''
    while len(ack) < 4:
        block = peer.recv(4 - len(ack))
        require(block, ack)
        ack += block
    require(ack == b'\x00\x00\x00\x03')
    require(peer.recv(1) == b'')

    deadline = time.monotonic() + 3
    while b'HOOK-CLOSED' not in c.output and time.monotonic() < deadline:
        time.sleep(0.02)
    c.barrier('hook-closed')
    if b'HOOK-RAN' not in c.output:
        raise AssertionError(c.output[-1800:])
    if b'HOOK-CLOSED' not in c.output:
        raise AssertionError(c.output[-1800:])
    require((c.path / 'hook.bin').read_bytes() == b'abc')

    c.command('/on ^DCC_STAT * {echo DCC-NUMBER $0}')
    c.send(f':peer!u@h PRIVMSG bxreview :\x01DCC SEND next.bin 2130706433 {port} 1\x01\r\n'.encode())
    c.barrier('offer-next')
    start = len(c.output)
    c.command('/dcc list')
    c.barrier('listed-next')
    if b'DCC-NUMBER 1' not in c.output[start:]:
        raise AssertionError(c.output[start:])
    print('dcc-erase-hook PASS', flush=True)
finally:
    if peer:
        peer.close()
    listener.close()
    c.close()
    if c.process.returncode != 0:
        raise AssertionError(c.output[-2500:])
    require(b'ERROR: AddressSanitizer' not in c.output)
    require(b'runtime error:' not in c.output)
