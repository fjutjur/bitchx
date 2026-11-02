#!/usr/bin/env python3
"""Exercise real detach/reconnect on loopback, with a private temporary HOME."""
import ctypes
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
CLIENT = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "source/BitchX"
HELPER = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else ROOT / "source/scr-bx"
LEGACY_CLIENT = "--legacy-client" in sys.argv[3:]
CHECK_RETRY = "--check-retry" in sys.argv[3:]

class Frame(ctypes.Structure):
    _fields_ = [("pgrp", ctypes.c_int), ("pid", ctypes.c_int),
                ("uid", ctypes.c_uint), ("cols", ctypes.c_int),
                ("rows", ctypes.c_int), ("tty", ctypes.c_char * 80),
                ("cookie", ctypes.c_char * 30), ("password", ctypes.c_char * 80),
                ("termid", ctypes.c_char * 81)]

def start(argv, env):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 25, 80, 0, 0))
    child = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave,
                             env=env, start_new_session=True)
    os.close(slave)
    return child, master

def drain(fd, seconds):
    result = b""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if select.select([fd], [], [], max(0, until-time.monotonic()))[0]:
            try:
                data = os.read(fd, 65536)
                if not data: break
                result += data
            except OSError:
                break
    return result

def await_file(path, seconds=5):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        found = list(path.glob("*"))
        if found: return found[0]
        time.sleep(.05)
    raise AssertionError("detach did not create its private cookie")

for attach_password in (None, "test-only-password"):
    with tempfile.TemporaryDirectory(prefix="bx-reattach-") as home:
        env = os.environ.copy()
        env.update(HOME=home, TERM="xterm")
        env.pop("IRCSERVER", None)
        if LEGACY_CLIENT:
            # Older clients make screens directly and expect .BitchX to exist.
            (Path(home) / ".BitchX").mkdir(mode=0o700)
        detached_pid = None
        child = helper = None
        master = hmaster = None
        try:
            client_args = [str(CLIENT), "-N", "-A", "-q", "-n", "bxreattach"]
            if LEGACY_CLIENT:
                client_args.append("-P")
            child, master = start(client_args, env)
            drain(master, 1)
            os.write(master, ("/detach" + (" " + attach_password if attach_password else "") + "\n").encode())
            cookie_file = await_file(Path(home) / ".BitchX/screens")
            child.wait(timeout=5)
            pid_file = Path(home) / ".BitchX/pid.bxreattach"
            until = time.monotonic() + 5
            while time.monotonic() < until and not pid_file.exists(): time.sleep(.05)
            detached_pid = int(pid_file.read_text().strip())
            port = int(cookie_file.name.split(".")[0])
            cookie = cookie_file.read_bytes().strip()
            assert len(cookie) == 28
            assert cookie_file.stat().st_mode & 0o777 == 0o600
            def frame():
                p = Frame()
                p.pid, p.pgrp, p.uid = detached_pid, os.getpgrp(), os.getuid()
                p.cols, p.rows = 80, 25
                p.tty, p.termid, p.cookie = b"/dev/pts/test", b"xterm", cookie
                p.password = attach_password.encode() if attach_password else b""
                return p
            bad = []
            p = frame(); p.cookie = b"x" * 30; bad.append(bytes(p))
            p = frame(); p.password = b"x" * 80; bad.append(bytes(p))
            p = frame(); p.termid = b"x" * 81; bad.append(bytes(p))
            p = frame(); p.tty = b"x" * 80; bad.append(bytes(p))
            p = frame(); p.pid = -1; bad.append(bytes(p))
            p = frame(); p.rows = -1; bad.append(bytes(p))
            p = frame(); p.cols = 2147483647; bad.append(bytes(p))
            p = frame(); p.password = b"wrong-password"; bad.append(bytes(p))
            bad.append(bytes(frame())[:12])
            for payload in ([] if LEGACY_CLIENT else bad):
                with socket.create_connection(("127.0.0.1", port), timeout=6) as conn:
                    conn.sendall(payload)
                    conn.shutdown(socket.SHUT_WR)
                    assert conn.recv(1) == b"", "invalid request was accepted"
                os.kill(detached_pid, 0)
            if CHECK_RETRY:
                rejected, rmaster = start([str(HELPER), "-p"], env)
                try:
                    assert b"Enter password" in drain(rmaster, .5)
                    os.write(rmaster, b"wrong-password\n")
                    rejected.wait(timeout=8)
                    assert rejected.returncode != 0
                    assert cookie_file.exists() and cookie_file.stat().st_mode & 0o777 == 0o600, \
                        "failed attachment did not restore detached mode"
                finally:
                    if rejected.poll() is None:
                        rejected.terminate(); rejected.wait(timeout=3)
                    os.close(rmaster)
            helper, hmaster = start([str(HELPER)] + (["-p"] if attach_password else []), env)
            if attach_password:
                prompt = drain(hmaster, .5)
                assert b"Enter password" in prompt
                os.write(hmaster, attach_password.encode() + b"\n")
            drain(hmaster, 2)
            assert helper.poll() is None, "valid scr-bx helper failed to attach"
            assert not cookie_file.exists(), "successful attach left its cookie behind"
            os.write(hmaster, b"/echo REATTACH_REGRESSION_OK\n")
            output = drain(hmaster, 1)
            assert b"REATTACH_REGRESSION_OK" in output
            os.write(hmaster, b"/quit\n")
            drain(hmaster, 1)
            helper.wait(timeout=5)
            detached_pid = None
            print("client and helper reattached successfully; malformed frames checked:",
                  not LEGACY_CLIENT, "password:", bool(attach_password))
        finally:
            if detached_pid:
                try: os.kill(detached_pid, signal.SIGTERM)
                except ProcessLookupError: pass
            else:
                # A failed early detach may not have written its PID file yet.
                for proc in Path("/proc").glob("[0-9]*"):
                    try:
                        if (proc / "exe").resolve() == CLIENT and ("HOME=" + home).encode() in (proc / "environ").read_bytes().split(b"\0"):
                            os.kill(int(proc.name), signal.SIGTERM)
                    except (OSError, ProcessLookupError):
                        pass
            for process in (child, helper):
                if process and process.poll() is None:
                    process.terminate()
                    try: process.wait(timeout=3)
                    except subprocess.TimeoutExpired: process.kill(); process.wait()
            for fd in (master, hmaster):
                if fd is not None: os.close(fd)
