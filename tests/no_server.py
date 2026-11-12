#!/usr/bin/env python3
"""With no server named anywhere the client waits for /SERVER.

Usage: python3 tests/no_server.py /absolute/path/to/BitchX
The fixture's client is started without a server and with an empty HOME
and IRCLIB, so there is no servers file.  It must say so, stay up through
the commands that act on the server list or index it, connect to the loopback server
named with /SERVER and exit cleanly on /QUIT.  /NOTIFY and /WATCH
entries made before then are saved by /SAVE and kept for that server.
Deleting that server again leaves an empty list, not an exit.
"""
import re
import subprocess

import network_regression
from network_regression import Client  # consumes the binary path

NOTICE = b"Use /Server to connect to a server"
SGR = re.compile(rb"\x1b\[[0-9;]*m")


class NoServerClient(Client):
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            server = args.pop()
            process = real(args, **kwargs)
            host, port = server.split(":")
            process.stdin.write(b"/notify bob\n/watch +carol\n/save\n"
                                b"/server\n/server +\n/server -\n/reconnect\n"
                                b"/disconnect\n/server -send 0 PING :x\n"
                                b"/eval echo $isaway(0) $usermode()\n"
                                b"/redirect nobody /echo x\n/nick\n"
                                b"/server %s %s\n" % (host.encode(), port.encode()))
            process.stdin.flush()
            return process

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


c = NoServerClient()
try:
    saved = (c.path / ".BitchX" / "BitchX.sav").read_text()
    assert "NOTIFY bob!*@*\nWATCH +carol\n" in saved, saved
    assert saved.endswith("\nBANTYPE B\n"), saved[-200:]
    c.command("/eval echo $toupper(kept-[$notify()]-[$watch()])")
    c.wait_output("kept")
    assert b"KEPT-[BOB]-[CAROL]" in c.output, c.output[-3000:]
    c.command("/disconnect no server done")
    c.wait_wire(lambda line: line == b"QUIT :no server done")
    c.command("/server -delete 0")
    c.command("/save")
    c.wait_output("deleted")
    saved = (c.path / ".BitchX" / "BitchX.sav").read_text()
    assert "NOTIFY bob!*@*\nWATCH +carol\n" in saved, saved
    c.command("/quit")
    c.process.wait(timeout=5)
    c.server_reader.join(timeout=2)
    c.reader.join(timeout=2)
    text = SGR.sub(b"", bytes(c.output))
    assert text.rindex(NOTICE) > text.index(b"Deleting server [0]"), text[-3000:]
    assert c.process.returncode == 0, text[-3000:]
    # The notice comes at startup, before the first command's reply.
    assert NOTICE in text, text[-3000:]
    assert text.index(NOTICE) < text.index(b"The server list is empty"), text[-3000:]
    assert text.count(b"Connecting to port") == 1, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
finally:
    c.close()
print("no server PASS", flush=True)
