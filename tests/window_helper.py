#!/usr/bin/env python3
"""Offline /WINDOW CREATE fixture; run only in a scratch, private /tmp sandbox.

Configure with a scratch --prefix, build BitchX and wserv, and stage the built
wserv at <prefix>/lib/bx/wserv. Then run this script with both binary paths.
The controlled `screen` launcher pauses before connecting so the test can
inspect the pending socket. It never starts a real screen or IRC session.
"""
import errno
import os
from pathlib import Path
import pty
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time


def launcher():
    fixture = Path(os.environ["BXW_FIXTURE"])
    helper, address = sys.argv[-2:]
    if Path(helper).resolve() != Path(os.environ["BXW_HELPER"]).resolve():
        raise RuntimeError("BitchX used the wrong wserv")
    (fixture / "pending.tmp").write_text(f"{os.getpid()}\n{address}\n")
    (fixture / "pending.tmp").replace(fixture / "pending")
    deadline = time.monotonic() + 5
    while not (fixture / "go").exists():
        if time.monotonic() >= deadline:
            raise TimeoutError("launcher was not released")
        time.sleep(0.01)

    master, slave = pty.openpty()
    control = os.open(fixture / "control", os.O_RDWR | os.O_NONBLOCK)
    output = os.open(fixture / "helper-output", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    child = subprocess.Popen([helper, address], stdin=slave, stdout=slave,
                             stderr=slave, start_new_session=True)
    os.close(slave)
    total = 0
    try:
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline and child.poll() is None:
            readable, _, _ = select.select([master, control], [], [], 0.1)
            if control in readable:
                chunk = os.read(control, 4096)
                if chunk:
                    os.write(master, chunk)
            if master in readable:
                try:
                    chunk = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                room = max(0, 65536 - total)
                total += os.write(output, chunk[:room]) if room else 0
    finally:
        if child.poll() is None:
            child.kill()
        child.wait(timeout=2)
        os.close(master)
        os.close(control)
        os.close(output)


def run(binary, helper):
    with tempfile.TemporaryDirectory(prefix="bxw-fixture-") as directory:
        fixture = Path(directory)
        home = fixture / "home"
        home.mkdir()
        bin_dir = fixture / "bin"
        bin_dir.mkdir()
        (bin_dir / "screen").symlink_to(Path(__file__).resolve())
        probe = fixture / "probe.bx"
        probe.write_text("echo WINDOW-HELPER-ACCEPTED\n")
        os.mkfifo(fixture / "control", 0o600)
        master, slave = pty.openpty()
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("DISPLAY", "XTERM")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home),
                   PATH=str(bin_dir) + os.pathsep + env.get("PATH", ""),
                   TERM="xterm", STY="bxw-fixture", BXW_FIXTURE=directory,
                   BXW_HELPER=str(helper))
        client = subprocess.Popen([str(binary), "-N", "-q", "-n", "bxwindow",
                                   "127.0.0.1:1"], stdin=slave, stdout=slave,
                                  stderr=slave, env=env, cwd=directory,
                                  start_new_session=True)
        os.close(slave)
        main_output = bytearray()
        launcher_pid = None

        def pump():
            if select.select([master], [], [], 0.05)[0]:
                try:
                    chunk = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    return
                main_output.extend(chunk[:max(0, 65536 - len(main_output))])

        def until(predicate, description, seconds=6):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if predicate():
                    return
                if client.poll() is not None:
                    raise AssertionError(f"BitchX exited waiting for {description}")
                pump()
            raise AssertionError(f"timed out waiting for {description}: {main_output[-1000:]!r}")

        try:
            until(lambda: len(main_output) > 0, "client startup")
            os.write(master, b"/window create\n")
            pending = fixture / "pending"
            until(pending.exists, "controlled screen launch")
            launcher_pid_text, address = pending.read_text().splitlines()
            launcher_pid = int(launcher_pid_text)
            sock = Path(address)
            assert sock.is_absolute() and sock.name == "socket"
            assert sock.parent.parent == Path("/tmp")
            assert sock.parent.stat().st_mode & 0o777 == 0o700
            assert sock.stat().st_mode & 0o170000 == 0o140000
            # The launcher has not connected yet. A different UID cannot
            # traverse the private directory, even if it learns the path.
            if os.geteuid() == 0:
                pid = os.fork()
                if pid == 0:
                    signal.alarm(2)
                    try:
                        os.setgid(65534)
                        os.setuid(65534)
                    except OSError:
                        os._exit(3)  # UID is not mapped in this namespace.
                    try:
                        intruder = socket.socket(socket.AF_UNIX)
                        intruder.connect(address)
                    except PermissionError:
                        os._exit(0)
                    except OSError:
                        os._exit(2)
                    os._exit(1)
                _, status = os.waitpid(pid, 0)
                result = os.waitstatus_to_exitcode(status)
                assert result in (0, 3), "other UID reached socket"
                if result == 3:
                    print("cross-UID connect skipped: UID is not mapped")

            (fixture / "go").touch()
            until(lambda: not sock.exists(), "wserv connection")
            time.sleep(0.2)
            control = os.open(fixture / "control", os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(control, f"/load {probe}\n".encode())
            finally:
                os.close(control)
            output = fixture / "helper-output"
            until(lambda: output.exists() and b"WINDOW-HELPER-ACCEPTED" in output.read_bytes(),
                  "command through genuine wserv")
            assert not sock.parent.exists(), "private socket directory leaked"
            print("WINDOW CREATE: private socket, genuine helper input and cleanup PASS")
        finally:
            if client.poll() is None:
                client.kill()
            client.wait(timeout=3)
            if launcher_pid:
                try:
                    os.kill(launcher_pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
            os.close(master)


if __name__ == "__main__":
    if Path(sys.argv[0]).name == "screen":
        launcher()
    elif len(sys.argv) == 3:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    else:
        raise SystemExit("usage: window_helper.py <scratch BitchX> <staged scratch wserv>")
