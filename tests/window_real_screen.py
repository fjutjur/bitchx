#!/usr/bin/env python3
"""Offline /WINDOW CREATE smoke test with real GNU screen and wserv.

Run only through the bounded bwrap wrapper (private PID/net/home/tmp). Build
in /scratch and stage the matching helper either there or in the wrapper's
private /usr/local/lib/bx tmpfs, then pass both paths below.
No X server or external IRC connection is used.
"""
import os
from pathlib import Path
import re
import resource
import secrets
import stat
import subprocess
import sys
import tempfile
import time


SCREEN = Path("/usr/bin/screen")
SCRATCH = Path("/scratch")


def preflight(binary, helper):
    if not (SCREEN.resolve() == SCREEN and SCREEN.is_file() and os.access(SCREEN, os.X_OK)):
        raise AssertionError
    if not (SCRATCH.is_mount() and Path("/source").is_dir()):
        raise AssertionError
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] > 256:
        raise AssertionError
    status = Path("/proc/self/status").read_text()
    if not re.search(r"^NoNewPrivs:\s+1$", status, re.M):
        raise AssertionError
    if int(re.search(r"^CapEff:\s+([0-9a-f]+)$", status, re.M)[1], 16) != 0:
        raise AssertionError
    if sum(p.name.isdigit() for p in Path("/proc").iterdir()) > 128:
        raise AssertionError
    if not binary.is_relative_to(SCRATCH):
        raise AssertionError
    if not (helper.is_relative_to(SCRATCH) or (
        helper.parent == Path('/usr/local/lib/bx') and helper.parent.is_mount())):
        raise AssertionError
    for path in (binary, helper):
        if not (path.is_file() and os.access(path, os.X_OK)):
            raise AssertionError
    if os.fsencode(str(helper)) not in binary.read_bytes():
        raise AssertionError("binary has another WSERV_PATH")


def screen_command(env, session, *args):
    return subprocess.run([str(SCREEN), "-S", session, *args], env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=3)


def until(check, description, seconds=8):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        time.sleep(0.1)
    raise AssertionError(f"timed out waiting for {description}")


def socket_files(directory):
    found = []
    for parent, dirs, files in os.walk(directory, followlinks=False):
        for name in dirs + files:
            path = Path(parent) / name
            st = path.lstat()
            if st.st_uid != os.geteuid() or stat.S_ISLNK(st.st_mode):
                raise AssertionError
            if stat.S_ISSOCK(st.st_mode):
                found.append(path)
    return found


def helper_pids(helper):
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if Path(os.readlink(proc / "exe")) == helper:
                found.append(int(proc.name))
        except (FileNotFoundError, PermissionError):
            pass
    return found


def run(binary, helper):
    preflight(binary, helper)
    with tempfile.TemporaryDirectory(prefix="bxw-real-", dir=SCRATCH) as temp:
        root = Path(temp)
        screen_dir = root / "screen-sockets"
        screen_dir.mkdir(mode=0o700)
        home = root / "home"
        home.mkdir(mode=0o700)
        empty_rc = root / "screenrc"
        empty_rc.touch(mode=0o600)
        probe = root / "probe.bx"
        marker = f"BXW-REAL-{secrets.token_hex(8)}"
        probe.write_text(f"echo {marker}\n")
        session = f"bxw-{os.getpid()}-{secrets.token_hex(4)}"
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("DISPLAY", "STY", "XTERM")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home),
                   SCREENDIR=str(screen_dir), SCREENRC=str(empty_rc),
                   SYSSCREENRC=str(empty_rc), PATH="/usr/bin:/bin", TERM="xterm")
        if list(screen_dir.iterdir()):
            raise AssertionError
        if screen_dir.stat().st_uid != os.geteuid():
            raise AssertionError
        if screen_dir.stat().st_mode & 0o777 != 0o700:
            raise AssertionError

        log = root / "screen-start.log"
        with log.open("wb") as stream:
            proc = subprocess.Popen(
                [str(SCREEN), "-D", "-m", "-S", session, str(binary),
                 "-N", "-q", "-n", "bxwindow", "127.0.0.1:1"],
                env=env, cwd=root, stdin=subprocess.DEVNULL,
                stdout=stream, stderr=subprocess.STDOUT,
                start_new_session=True)
        private_socket_verified = False
        try:
            def window_present(number):
                answer = screen_command(env, session, "-p", str(number), "-Q", "number")
                return answer.returncode == 0 and answer.stdout.strip().startswith(str(number).encode())

            # Verify the session socket belongs to this private SCREENDIR
            # before sending commands to a named GNU screen session.
            until(lambda: len(socket_files(screen_dir)) == 1 or proc.poll() is not None,
                  "private screen socket")
            if proc.poll() is not None:
                raise AssertionError(log.read_bytes()[-8192:])
            private_socket_verified = True
            until(lambda: window_present(0), "initial BitchX window")
            sent = screen_command(env, session, "-p", "0", "-X", "stuff", "/window create\r")
            if sent.returncode != 0:
                raise AssertionError(sent.stdout[-8192:])
            until(lambda: window_present(1), "new GNU screen window")
            until(lambda: len(helper_pids(helper)) == 1, "genuine wserv process")
            time.sleep(0.2)

            sent = screen_command(env, session, "-p", "1", "-X", "stuff", f"/load {probe}\r")
            if sent.returncode != 0:
                raise AssertionError(sent.stdout[-8192:])
            hardcopy = root / "window-1.txt"

            def output_has_marker():
                hardcopy.unlink(missing_ok=True)
                result = screen_command(env, session, "-p", "1", "-X", "hardcopy", str(hardcopy))
                if result.returncode or not hardcopy.is_file():
                    return False
                data = hardcopy.read_bytes()
                if len(data) > 65536:
                    raise AssertionError
                if b"AddressSanitizer" in data or b"runtime error:" in data:
                    raise AssertionError
                return marker.encode() in data

            until(output_has_marker, "echo from second screen", 10)
            sent = screen_command(env, session, "-p", "1", "-X", "stuff", "/window delete\r")
            if sent.returncode != 0:
                raise AssertionError(sent.stdout[-8192:])
            until(lambda: not helper_pids(helper), "wserv exit after window delete")
            sent = screen_command(env, session, "-p", "0", "-X", "stuff", "/quit smoke complete\r")
            if sent.returncode != 0:
                raise AssertionError(sent.stdout[-8192:])
            proc.wait(timeout=5)
            if proc.returncode != 0:
                raise AssertionError(log.read_bytes()[-8192:])
            until(lambda: not socket_files(screen_dir), "GNU screen socket cleanup", 2)
            print("real GNU screen: second window, genuine wserv, harmless echo and cleanup PASS")
        finally:
            if proc.poll() is None:
                if private_socket_verified:
                    try:
                        screen_command(env, session, "-X", "quit")
                    except subprocess.TimeoutExpired:
                        pass
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: window_real_screen.py <scratch BitchX> <staged scratch wserv>")
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
