#!/usr/bin/env python3
"""With no server named anywhere the client waits for /SERVER.

Usage: python3 tests/no_server.py /absolute/path/to/BitchX
The fixture's client is started without a server and with an empty HOME
and IRCLIB, so there is no servers file.  It must say so, stay up
through the commands that act on the server list or index it, connect to
the loopback server named with /SERVER and exit cleanly on /QUIT.
/NOTIFY and /WATCH entries made before then are saved by /SAVE and kept
for that server; clearing them clears them.  /SERVER -DELETE refuses to
delete that only entry.  /QUIT with no reason before any server has
accepted a nick names the nick given with -n, as a connected client does.

A client that still had a compiled-in server list would dial it at
startup, so the test runs in a network namespace of its own with only
loopback (unshare -rn), and is skipped where that is not possible.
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
import tempfile

from compat import report, utf8_locale

IFREQ = "16sH22x"
if os.environ.get("BX_NO_SERVER_NETNS") != "1":
    if shutil.which("unshare") and subprocess.run(
            ["unshare", "-rn", "true"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL).returncode == 0:
        os.environ["BX_NO_SERVER_NETNS"] = "1"
        os.execvp("unshare", ["unshare", "-rn", sys.executable] + sys.argv)
    report("SKIP", "unshare -rn does not work here; the client is not started "
           "outside a network namespace")
    sys.exit(77)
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


def unconnected_quit(server=(), reasons=None):
    # Quit before any server has accepted a nick: with an empty server
    # list, or with a listed server and -N.  The reason comes from a
    # BitchX.quit on the load path or, without one, the built-in default.
    with tempfile.TemporaryDirectory(prefix="bitchx-quit-") as temp:
        path = Path(temp)
        (path / ".BitchX").mkdir(mode=0o700)
        if reasons is not None:
            (path / "BitchX.quit").write_text(reasons)
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=temp, IRCLIB=temp, IRCPATH=temp, TERM="xterm",
                   LC_ALL=utf8_locale(),
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        process = subprocess.Popen(
            [network_regression.BINARY, "-d", "-A", "-q", "-N", "-n", "bxreview"]
            + list(server), cwd=temp, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = process.communicate(b"/quit\n", timeout=10)[0]
    text = SGR.sub(b"", out)
    assert process.returncode == 0, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
    return [line for line in text.split(b"\n") if b"SignOff: " in line]


DEFAULT_SIGNOFF = b"SignOff: bxreview (bxreview has no reason)"
signoff = unconnected_quit()
assert len(signoff) == 1 and signoff[0].endswith(DEFAULT_SIGNOFF), signoff
signoff = unconnected_quit(reasons="# comment\n$0 left, $1 too\n")
assert len(signoff) == 1 and signoff[0].endswith(
    b"SignOff: bxreview (bxreview left, bxreview too)"), signoff
signoff = unconnected_quit(server=["127.0.0.1:1"])
assert len(signoff) == 1 and signoff[0].endswith(DEFAULT_SIGNOFF), signoff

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
    signoff = [line for line in text.split(b"\n") if b"SignOff: " in line]
    assert len(signoff) == 1 and signoff[0].endswith(DEFAULT_SIGNOFF), signoff
    # The notice comes at startup, before the first command's reply.
    assert NOTICE in text, text[-3000:]
    assert text.index(NOTICE) < text.index(b"The server list is empty"), text[-3000:]
    assert text.count(b"Connecting to port") == 1, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
finally:
    c.close()
print("no server PASS", flush=True)
