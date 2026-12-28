#!/usr/bin/env python3
"""Exercise shipped scripts and raw CP437 display in a loopback PTY session."""
from contextlib import ExitStack
import errno
import fcntl
import os
from pathlib import Path
import pty
import re
import select
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

from compat import acknowledge

binary = Path(sys.argv[1]).resolve(strict=True)
scripts = Path(__file__).resolve().parents[1] / "script"
art = b"frame[\xda\xc4\xbf\xb0\xb1\xb2\xdb]end"


def prepare(home):
    (home / ".BitchX").mkdir()
    for name in ("logger.bx", "query.bx", "bxtcl.tcl"):
        (home / name).write_bytes((scripts / name).read_bytes())

    (home / "smoke.bx").write_text("""set AUTO_RECONNECT OFF
load logger.bx
logconf a yes
load query.bx
window new
query Lina
window hide
eval quote PING :ready $querywin(Lina) $winvisible($querywin(Lina)) $cexist(LOADTCL)
""")
    # bxtcl.tcl passes a single string to ircii, whose current binding takes
    # command and arguments separately. Read past DOS ^Z to the final brace.
    (home / "check.tcl").write_text("""rename ircii bx_ircii
proc ircii {line} {bx_ircii {*}[split $line " "]}
set fp [open ./bxtcl.tcl r]
fconfigure $fp -eofchar {}
set program [read $fp]
close $fp
eval $program
putscr "BX-TCL-[info procs mirc2ansi]-[weed ov]"
""")


def exercise(master, listener, output):
    deadline = time.monotonic() + 10

    def drain_until(sock, expected):
        # Keep draining the PTY even during startup and /quit. A full
        # terminal buffer can otherwise block the client before it replies.
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(("timeout", expected, output[-1500:]))
            ready, _, _ = select.select([master, sock] if sock else [master], [], [], remaining)
            if sock in ready:
                return
            if master in ready:
                try:
                    data = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    data = b""
                if not data:
                    if sock:
                        raise AssertionError(("early exit", expected, output[-1500:]))
                    return
                output.extend(data)

    pending = b""

    def wait_line(prefix):
        nonlocal pending
        while True:
            while b"\n" not in pending:
                drain_until(peer, prefix)
                data = peer.recv(4096)
                if not data:
                    raise AssertionError(("disconnected", prefix, output[-1500:]))
                acknowledge(peer)
                pending += data
            line, pending = pending.split(b"\n", 1)
            if line.startswith(prefix):
                return line.rstrip(b"\r")

    drain_until(listener, "connection")
    peer, _ = listener.accept()
    with peer:
        wait_line(b"USER ")
        peer.sendall(b":loop.test 001 bxreview :Welcome\r\n"
                     b":loop.test 004 bxreview loop.test test iow ovbnt\r\n"
                     b":loop.test 376 bxreview :End of MOTD\r\n"
                     b"PING :welcome\r\n")
        wait_line(b"PONG welcome")
        os.write(master, b"/load smoke.bx\n")
        ready = wait_line(b"PING :ready")
        match = re.fullmatch(rb"PING :ready ([1-9][0-9]*) 0 ([01])", ready)
        if not match:
            raise AssertionError(("hidden query and Tcl support", ready, output[-1500:]))
        window, tcl = match[1], match[2] == b"1"
        peer.sendall(b":bxreview!guest@h JOIN :#classic\r\n"
                     b":loop.test 352 bxreview #classic guest h s bxreview H :0 Me\r\n"
                     b":Lina!u@h JOIN :#classic\r\n"
                     b":Lina!u@h PRIVMSG #classic :public " + art + b"\r\n"
                     b":Lina!u@h PRIVMSG bxreview :private note\r\n"
                     b"PING :default\r\n")
        wait_line(b"PONG default")
        os.write(master, b"/logconf c no\n/quote PING :disabled\n")
        wait_line(b"PING :disabled")
        peer.sendall(b":Lina!u@h PRIVMSG bxreview :skip this\r\n"
                     b"PING :skipped\r\n")
        wait_line(b"PONG skipped")
        os.write(master, b"/logconf c yes\n/quote PING :enabled\n")
        wait_line(b"PING :enabled")
        peer.sendall(b":Lina!u@h PRIVMSG bxreview :log again\r\n"
                     b":Lina!u@h NICK :Liv\r\n"
                     b"PING :processed\r\n")
        wait_line(b"PONG processed")
        os.write(master, b"/eval echo moved=$querywin(Lina),$querywin(Liv)-end\n")
        # Load last because bxtcl.tcl changes display and translation settings.
        if tcl:
            os.write(master, b"/loadtcl check.tcl\n")
        os.write(master, b"/quit smoke complete\n")
        drain_until(None, "exit")
    return window, tcl


with tempfile.TemporaryDirectory(prefix="bx-classic-") as tmp, socket.socket() as listener:
    home = Path(tmp).resolve()
    prepare(home)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("IRC") and k not in ("DISPLAY", "NAME", "ENV", "BASH_ENV")}
    env.update(HOME=str(home), TMPDIR=str(home), IRCLIB=str(home), IRCPATH=".",
               TERM="xterm", LC_ALL="C", STY="bitchx-regression",
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    output = bytearray()
    with ExitStack() as stack:
        master, slave = pty.openpty()
        stack.callback(os.close, master)
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 160, 0, 0))
            child = subprocess.Popen([binary, "-A", "-q", "-n", "bxreview", f"127.0.0.1:{port}"],
                                     cwd=home, env=env, stdin=slave, stdout=slave,
                                     stderr=slave, start_new_session=True)
        finally:
            os.close(slave)
        stack.callback(child.wait)
        stack.callback(child.kill)
        window, tcl = exercise(master, listener, output)
        if child.wait(timeout=5):
            raise AssertionError((child.returncode, output[-1500:]))

    plain = re.sub(rb"\x1b(?:\[[0-?]*[ -/]*[@-~]|[()][A-Za-z0-9]|[=>E])", b"", output)
    for error in (b"Unknown command", b"Unexpected EOF", b"Unexpected }", b"Unmatched ",
                  b"Tcl Error:", b"runtime error:", b"AddressSanitizer"):
        if error in plain:
            start = plain.index(error)
            raise AssertionError(plain[start:start + 500])
    if b"public " + art not in output:
        raise AssertionError(("CP437 message changed on the PTY", plain[-1500:]))
    expected = [b"\xf9\xed\xf9 logger.bx version", b"moved=-1," + window + b"-end"]
    if tcl:
        expected.append(b"BX-TCL-mirc2ansi-OV")
    for marker in expected:
        if marker not in plain:
            raise AssertionError(("missing PTY output", marker, plain[-1500:]))
    logs = home / ".BitchX/logs"
    public = (logs / "#classic.log").read_bytes()
    if b"<Lina> public " + art + b"\n" not in public:
        raise AssertionError(("#classic.log", public))
    private = (logs / "lina.log").read_bytes()
    if (b"<Lina> private note\n" not in private or b"skip this" in private
            or b"<Lina> log again\n" not in private):
        raise AssertionError(("lina.log", private))

print("PASS logger.bx, query.bx, CP437" + (", bxtcl.tcl" if tcl else " (without Tcl)"))
