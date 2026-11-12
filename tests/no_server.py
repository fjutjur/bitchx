#!/usr/bin/env python3
"""With no server named anywhere the client waits for /SERVER.

Usage: python3 tests/no_server.py /absolute/path/to/BitchX
The fixture's client is started without a server and with an empty HOME
and IRCLIB, so there is no servers file.  It must say so, stay up
through the commands that act on the server list or index it, connect to
the loopback server named with /SERVER and exit cleanly on /QUIT.
/NOTIFY and /WATCH entries made before then are saved by /SAVE and kept
for that server; clearing them clears them.  /SERVER -DELETE refuses to delete that only entry.

A client that still had a compiled-in server list would dial it at
startup, so the test runs in a network namespace of its own with only
loopback (unshare -rn).  Where that is not possible it runs only a
client that holds none of the hosts of the old list.
"""
import fcntl
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys

OLD_LIST = (b"irc.eversible.com", b"irc.choopa.net", b"irc.efnet.fr",
            b"ircnet.blacklotus.net", b"Chicago.IL.US.Undernet.org",
            b"irc.dal.net", b"irc.oftc.net", b"abstract.slashnet.org")
IFREQ = "16sH22x"
if os.environ.get("BX_NO_SERVER_NETNS") != "1":
    if shutil.which("unshare") and subprocess.run(
            ["unshare", "-rn", "true"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL).returncode == 0:
        os.environ["BX_NO_SERVER_NETNS"] = "1"
        os.execvp("unshare", ["unshare", "-rn", sys.executable] + sys.argv)
    found = [name for name in OLD_LIST if name in Path(sys.argv[1]).read_bytes()]
    if found:
        sys.exit(f"{sys.argv[1]} holds {found} and unshare -rn does not work "
                 "here: not starting a client that may dial them")
else:
    # The new namespace has only lo, and it is down.
    with socket.socket() as s:
        flags = struct.unpack(IFREQ, fcntl.ioctl(s, 0x8913, struct.pack(IFREQ, b"lo", 0)))[1]
        fcntl.ioctl(s, 0x8914, struct.pack(IFREQ, b"lo", flags | 1))  # IFF_UP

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
            process.stdin.write(b"/notify zed\n/notify -\n/watch +dave\n/watch C\n"
                                b"/notify bob\n/watch +carol\n/save\n"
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
    c.command("/server")
    c.command("/save")
    c.wait_output("refused")
    saved = (c.path / ".BitchX" / "BitchX.sav").read_text()
    assert "NOTIFY bob!*@*\nWATCH +carol\n" in saved, saved
    c.command("/quit")
    c.process.wait(timeout=5)
    c.server_reader.join(timeout=2)
    c.reader.join(timeout=2)
    text = SGR.sub(b"", bytes(c.output))
    refused = text.split(b"Can not delete the only server in the list\n")
    assert len(refused) == 2 and b"Deleting server" not in text, text[-3000:]
    assert re.search(rb"0\) 127\.0\.0\.1 \d+", refused[1]), text[-3000:]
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
