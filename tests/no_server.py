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
$N, /IRCNAME and $getreason() use that nick while a server is
connecting; the last two also with no server, where $N stays empty.
[group] headers in ~/.ircservers and IRCSERVER name the group of the
servers after them, with spaces around the name dropped; an empty or
unterminated header is skipped.

A client that still had a compiled-in server list would dial it at
startup, so the test runs in a network namespace of its own with only
loopback (unshare -rn), and is skipped where that is not possible.
"""
import fcntl
import os
from pathlib import Path
import pty
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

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


def client_env(temp):
    (Path(temp) / ".BitchX").mkdir(mode=0o700)
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
    env.update(HOME=temp, IRCLIB=temp, IRCPATH=temp, TERM="xterm",
               LC_ALL=utf8_locale(),
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    return env


def unconnected_quit(server=(), reasons=None):
    # Quit before any server has accepted a nick: with an empty server
    # list, or with a listed server and -N.  The reason comes from a
    # BitchX.quit on the load path or, without one, the built-in default.
    with tempfile.TemporaryDirectory(prefix="bitchx-quit-") as temp:
        env = client_env(temp)
        if reasons is not None:
            (Path(temp) / "BitchX.quit").write_text(reasons)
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


def wire_until(conn, marker):
    # Read until the whole line holding marker has arrived; a read can end
    # anywhere in a line.
    def complete():
        at = data.find(marker)
        return at >= 0 and b"\n" in data[at:]

    data = b""
    end = time.monotonic() + 8
    while not complete() and time.monotonic() < end:
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            continue
        if not chunk:
            break
        data += chunk
    assert complete(), (marker, data)
    return data


def retained_nick_quit():
    # A second window's server registers as bob while the primary server
    # has alice, then reconnects; before its new 001 it is not connected
    # but keeps bob.  One window per server needs the full-screen mode.
    listeners = [socket.socket(), socket.socket()]
    for s in listeners:
        s.bind(("127.0.0.1", 0))
        s.listen(2)
        s.settimeout(10)
    ports = [s.getsockname()[1] for s in listeners]
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
    output = bytearray()
    conns = []
    with tempfile.TemporaryDirectory(prefix="bitchx-quit-") as temp:
        child = subprocess.Popen(
            [network_regression.BINARY, "-A", "-q", "-N", "-n", "alice"],
            cwd=temp, env=client_env(temp), stdin=slave, stdout=slave,
            stderr=slave, start_new_session=True)
        os.close(slave)

        def drain():
            while True:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    return
                if not data:
                    return
                output.extend(data)

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            for i, (nick, command) in enumerate(
                    (("alice", b"/server 127.0.0.1 %d\n"),
                     ("bob", b"/window new server 127.0.0.1:%d\n"))):
                os.write(master, command % ports[i])
                conn = listeners[i].accept()[0]
                conn.settimeout(0.2)
                conns.append(conn)
                wire_until(conn, b"USER ")
                conn.sendall(b":s 001 %s :hi\r\n:s 376 %s :end\r\nPING :%s\r\n"
                             % (nick.encode(), nick.encode(), nick.encode()))
                wire_until(conn, b"PONG")
            os.write(master, b"/reconnect\n")
            conns.append(listeners[1].accept()[0])
            conns[-1].settimeout(0.2)
            wire_until(conns[-1], b"USER ")
            os.write(master, b"/quit\n")
            quits = [wire_until(conns[i], b"QUIT ") for i in (0, 2)]
            child.wait(timeout=5)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            for s in conns + listeners:
                s.close()
            reader.join(timeout=2)
            os.close(master)
    text = re.sub(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|[()][A-Za-z0-9]|[=>E])", b"",
                  bytes(output))
    assert child.returncode == 0, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
    return quits, text


def server_groups(spec, use_file):
    # The [group] and server lines /SERVER prints for a servers file or
    # an IRCSERVER holding spec.  -N keeps the client from connecting; it
    # prints the list at startup too, so take the last one.
    with tempfile.TemporaryDirectory(prefix="bitchx-groups-") as temp:
        env = client_env(temp)
        if use_file:
            (Path(temp) / ".ircservers").write_text(spec + "\n")
        else:
            env["IRCSERVER"] = spec
        process = subprocess.Popen(
            [network_regression.BINARY, "-d", "-A", "-q", "-N", "-n", "bxreview"],
            cwd=temp, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT)
        out = process.communicate(b"/server\n/quit\n", timeout=10)[0]
    text = SGR.sub(b"", out)
    assert process.returncode == 0, (spec, text[-3000:])
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
    assert b"Server list:" in text, (spec, text[-3000:])
    return [group or host for group, host in re.findall(
        rb"(\[[^\]\r\n]*\])\s*$|\d+\) (\S+ \d+)",
        text.rsplit(b"Server list:", 1)[1], re.M)]


# $1 of an ircname or reason is the user's nick; a placeholder with
# spaces in it would split there.
NICK_FILES = {"BitchX.ircnames": "RN[$0][$1]\n", "BitchX.kick": "GR[$0][$1]\n"}
NICK_COMMANDS = b"/eval echo N=[$N]\n/ircname\n/eval echo GR=[$getreason(them)]\n"


def nick_lines(text):
    lines = []
    for line in text.split(b"\n"):
        line = line.rstrip(b"\r")
        if re.match(rb"N=\[|GR=\[", line):
            lines.append(line)
        elif b"Randomly chose a new ircname: " in line:
            lines.append(line.split(b"ircname: ", 1)[1])
    return lines


def nick_expected(n, nick):
    return [b"N=[%s]" % n, b"RN[%s][%s]" % (nick, nick),
            b"GR=[GR[them][%s]]" % nick]


def unregistered_nick(server=()):
    # The nick in $N, /IRCNAME and $getreason() with no server connected.
    with tempfile.TemporaryDirectory(prefix="bitchx-nick-") as temp:
        env = client_env(temp)
        for name, text in NICK_FILES.items():
            (Path(temp) / name).write_text(text)
        process = subprocess.Popen(
            [network_regression.BINARY, "-d", "-A", "-q", "-N", "-n", "bxreview"]
            + list(server), cwd=temp, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = process.communicate(NICK_COMMANDS + b"/quit\n", timeout=10)[0]
    text = SGR.sub(b"", out)
    assert process.returncode == 0, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
    return nick_lines(text)


def connecting_nick():
    # The same while the server has not yet sent 001, and after it has.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(10)
    conn = None
    with tempfile.TemporaryDirectory(prefix="bitchx-nick-") as temp:
        env = client_env(temp)
        for name, text in NICK_FILES.items():
            (Path(temp) / name).write_text(text)
        process = subprocess.Popen(
            [network_regression.BINARY, "-d", "-A", "-q", "-n", "bxreview",
             "127.0.0.1:%d" % listener.getsockname()[1]], cwd=temp, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            conn = listener.accept()[0]
            conn.settimeout(0.2)
            wire_until(conn, b"USER ")
            # Commands run in order: the PING on the wire says the ones
            # before it have run.
            process.stdin.write(NICK_COMMANDS + b"/quote PING :unregistered\n")
            process.stdin.flush()
            wire_until(conn, b"PING :unregistered")
            conn.sendall(b":s 001 bxnew :hi\r\n:s 376 bxnew :end\r\nPING :bxnew\r\n")
            wire_until(conn, b"PONG")
            out = process.communicate(b"/eval echo $toupper(now-registered)\n"
                                      + NICK_COMMANDS + b"/quit\n", timeout=10)[0]
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if conn:
                conn.close()
            listener.close()
    text = SGR.sub(b"", out)
    assert process.returncode == 0, text[-3000:]
    assert b"ERROR: AddressSanitizer" not in text
    assert b"runtime error:" not in text
    before, _, after = text.partition(b"NOW-REGISTERED")
    return nick_lines(before), nick_lines(after)


DEFAULT_SIGNOFF = b"SignOff: bxreview (bxreview has no reason)"
signoff = unconnected_quit()
assert len(signoff) == 1 and signoff[0].endswith(DEFAULT_SIGNOFF), signoff
signoff = unconnected_quit(reasons="# comment\n$0 left, $1 too\n")
assert len(signoff) == 1 and signoff[0].endswith(
    b"SignOff: bxreview (bxreview left, bxreview too)"), signoff
signoff = unconnected_quit(server=["127.0.0.1:1"])
assert len(signoff) == 1 and signoff[0].endswith(DEFAULT_SIGNOFF), signoff
quits, text = retained_nick_quit()
for wire in quits:
    assert b"QUIT :bob has no reason\r\n" in wire, quits
assert b"SignOff: bob (bob has no reason)" in text, text[-3000:]
lines = unregistered_nick()
assert lines == nick_expected(b"", b"bxreview"), lines
lines = unregistered_nick(server=["127.0.0.1:1"])
assert lines == nick_expected(b"", b"bxreview"), lines
lines, registered = connecting_nick()
assert lines == nick_expected(b"bxreview", b"bxreview"), lines
assert registered == nick_expected(b"bxnew", b"bxnew"), registered

ONE, TWO = b"127.0.0.1 1", b"127.0.0.1 2"
for header, group in (("[net]", b"[net]"), ("[my net]", b"[my net]"),
                      ("[ group]", b"[group]"), ("[ group name ]", b"[group name]"),
                      ("[a  b]", b"[a  b]"), ('"[my net]"', b"[my net]"),
                      ("[", b"[unknown]"), ("[ ", b"[unknown]"),
                      ("[]", b"[unknown]"), ("[   ]", b"[unknown]"),
                      ("[unterminated", b"[unknown]")):
    for use_file in (True, False):
        for sep in ("\n", " "):
            got = server_groups(header + sep + "127.0.0.1:1", use_file)
            assert got == [group, ONE], (header, use_file, sep, got)
        # A skipped header leaves the group before it in place.
        got = server_groups("[old]\n127.0.0.1:1\n%s\n127.0.0.1:2" % header, use_file)
        want = [b"[old]", ONE] + ([] if group == b"[unknown]" else [group]) + [TWO]
        assert got == want, (header, use_file, got)
# An unterminated header does not take the brackets of the next one.
got = server_groups("[open 127.0.0.1:1 [net] 127.0.0.1:2", False)
assert got == [b"[unknown]", ONE, b"[net]", TWO], got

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
