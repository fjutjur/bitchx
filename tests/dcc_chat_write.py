#!/usr/bin/env python3
"""Loopback check that a DCC CHAT line the socket did not take is reported,
not shown as sent, and closes the chat.  Run through dcc_receive_integrity.sh, which builds
the write-fault preload."""
import os
import socket
import time

MARKER = 'bx-unsent-line'
os.environ['BX_TEST_SOCKET_WRITE_FAULT'] = MARKER
os.environ['LD_PRELOAD'] = os.environ['BX_TEST_PRELOAD']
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


def read_until(peer, needle, got=b''):
    while needle not in got:
        block = peer.recv(4096)
        require(block, got)
        got += block
    return got


c = Client()
peer = None
try:
    c.command('/on ^DCC_LOST * {echo $toupper(dcc-lost) $*}')
    c.command('/dcc chat peer')
    offer = c.wait_wire(lambda l: b'DCC CHAT ' in l)
    port = int(offer.rstrip(b'\x01').split()[-1])
    peer = socket.create_connection(('127.0.0.1', port), timeout=8)
    peer.sendall(b'hello-from-peer\n')
    wait_output(c, b'hello-from-peer')
    c.command('/msg =peer first-line')
    got = read_until(peer, b'first-line\n')
    start = len(c.output)
    c.command('/msg =peer ' + MARKER)
    c.barrier('unsent')
    wait_output(c, b'not sent')
    # The failed line is reported, and is not echoed as a sent message.
    if MARKER.encode() in c.output[start:]:
        raise AssertionError(c.output[start:])
    # A write that cannot complete closes the chat, and the lost line
    # never reached the peer.
    wait_output(c, b'DCC-LOST peer CHAT')
    peer.settimeout(8)
    while True:
        block = peer.recv(4096)
        if not block:
            break
        got += block
    require(MARKER.encode() not in got, got)
    print('dcc chat unsent line PASS', flush=True)
finally:
    if peer:
        peer.close()
    c.close()
    if c.process.returncode != 0:
        raise AssertionError(c.output[-2500:])
    require(b'ERROR: AddressSanitizer' not in c.output)
    require(b'runtime error:' not in c.output)
