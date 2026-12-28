#!/usr/bin/env python3
"""Offline /WINDOW CREATE fixture; run only in a scratch, private /tmp sandbox.

Configure with a scratch --prefix, build BitchX and wserv, and stage the built
wserv at <prefix>/lib/bx/wserv. Then run this script with both binary paths.
Use --observe-legacy <old BitchX> to observe the original TCP acceptance
with a dummy peer. Both modes use a dummy IRC address and no live session.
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
    legacy = os.environ.get("BXW_LEGACY") == "1"
    if legacy:
        helper, host, port = sys.argv[-3:]
        if host != "127.0.0.1" or not 1 <= int(port) <= 65535:
            raise RuntimeError("unexpected legacy helper address")
        address = f"{host}\n{port}"
    else:
        helper, address = sys.argv[-2:]
        if Path(helper).resolve() != Path(os.environ["BXW_HELPER"]).resolve():
            raise RuntimeError("BitchX used the wrong wserv")
    (fixture / "pending.tmp").write_text(f"{os.getpid()}\n{address}\n")
    (fixture / "pending.tmp").replace(fixture / "pending")
    if legacy or os.environ.get("BXW_TIMEOUT") == "1":
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not (fixture / "stop").exists():
            time.sleep(0.05)
        return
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


def run(binary, helper=None, legacy=False, timeout=False, xterm=False):
    with tempfile.TemporaryDirectory(prefix="bxw-fixture-") as directory:
        fixture = Path(directory)
        home = fixture / "home"
        home.mkdir()
        bin_dir = fixture / "bin"
        bin_dir.mkdir()
        (bin_dir / ("xterm" if xterm else "screen")).symlink_to(Path(__file__).resolve())
        probe = fixture / "probe.bx"
        marker = b"LEGACY-PEER-ACCEPTED" if legacy else b"WINDOW-HELPER-ACCEPTED"
        probe.write_text(f"echo {marker.decode()}\n")
        os.mkfifo(fixture / "control", 0o600)
        master, slave = pty.openpty()
        tty_name = os.ttyname(slave)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("DISPLAY", "XTERM")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home),
                   PATH=str(bin_dir) + os.pathsep + env.get("PATH", ""),
                   TERM="xterm", STY="bxw-fixture", BXW_FIXTURE=directory,
                   BXW_HELPER=str(helper or ""), BXW_LEGACY="1" if legacy else "0",
                   BXW_TIMEOUT="1" if timeout else "0")
        if xterm:
            env.pop("STY", None)
            env.update(DISPLAY=":9876", XTERM=str(bin_dir / "xterm"))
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
                main_output.extend(chunk)
                if len(main_output) > 65536:
                    del main_output[:-65536]

        def until(predicate, description, seconds=6):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                if predicate():
                    return
                if client.poll() is not None:
                    raise AssertionError(f"BitchX exited waiting for {description}: {main_output[-8192:]!r}")
                pump()
            raise AssertionError(f"timed out waiting for {description}: {main_output[-8192:]!r}")

        try:
            until(lambda: len(main_output) > 0, "client startup")
            if legacy:
                # The old path dereferences an unset SCREEN_OPTIONS before
                # launching wserv; seed a harmless option for this fixture.
                os.write(master, b"/set SCREEN_OPTIONS bxw-fixture\n")
            os.write(master, b"/window create\n")
            pending = fixture / "pending"
            until(pending.exists, "controlled screen launch")
            fields = pending.read_text().splitlines()
            launcher_pid_text = fields[0]
            launcher_pid = int(launcher_pid_text)
            if legacy:
                host, port = fields[1:]
                peer_output = bytearray()
                with socket.create_connection((host, int(port)), timeout=2) as peer:
                    peer.sendall(tty_name.encode() + b"\n")
                    # Let the client consume the tty line before terminal
                    # input; dgets may otherwise buffer both together.
                    if select.select([peer], [], [], 2)[0]:
                        peer_output.extend(peer.recv(4096))
                    else:
                        time.sleep(0.2)
                    peer.sendall(f"/load {probe}\n".encode())

                    def received_marker():
                        if select.select([peer], [], [], 0)[0]:
                            room = max(0, 65536 - len(peer_output))
                            peer_output.extend(peer.recv(4096)[:room])
                        return marker in peer_output or marker in main_output

                    until(received_marker, "dummy peer command effect")
                if b"AddressSanitizer" in main_output + peer_output:
                    raise AssertionError
                if b"runtime error:" in main_output + peer_output:
                    raise AssertionError
                print("legacy first connector: terminal command accepted (same UID; cross-UID untested) PASS")
                return

            address = fields[1]
            sock = Path(address)
            if not (sock.is_absolute() and sock.name == "socket"):
                raise AssertionError
            if sock.parent.parent != Path("/tmp"):
                raise AssertionError
            if sock.parent.stat().st_mode & 0o777 != 0o700:
                raise AssertionError
            if sock.stat().st_mode & 0o170000 != 0o140000:
                raise AssertionError
            if timeout:
                until(lambda: not sock.parent.exists(), "socket cleanup after helper timeout", 13)
                if b"AddressSanitizer" in main_output:
                    raise AssertionError
                if b"runtime error:" in main_output:
                    raise AssertionError
                print("WINDOW CREATE: absent helper timed out and private socket cleaned PASS")
                return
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
                if result not in (0, 3):
                    raise AssertionError("other UID reached socket")
                if result == 3:
                    print("cross-UID connect skipped: UID is not mapped")
            else:
                print("cross-UID connect skipped: fixture runs as one UID")

            (fixture / "go").touch()
            until(lambda: not sock.exists(), "wserv connection")
            time.sleep(0.2)
            control = os.open(fixture / "control", os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(control, f"/load {probe}\n".encode())
            finally:
                os.close(control)
            output = fixture / "helper-output"
            until(lambda: output.exists() and marker in output.read_bytes(),
                  "command through genuine wserv")
            if sock.parent.exists():
                raise AssertionError("private socket directory leaked")
            combined = main_output + output.read_bytes()
            if b"AddressSanitizer" in combined:
                raise AssertionError
            if b"runtime error:" in combined:
                raise AssertionError
            print("WINDOW CREATE: " + ("controlled xterm" if xterm else "controlled screen") + ": private socket, genuine helper input and cleanup PASS")
        finally:
            (fixture / "stop").touch()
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
    if Path(sys.argv[0]).name in ("screen", "xterm"):
        launcher()
    elif len(sys.argv) == 3 and sys.argv[1] == "--observe-legacy":
        run(Path(sys.argv[2]).resolve(), legacy=True)
    elif len(sys.argv) == 4 and sys.argv[1] == "--timeout-only":
        run(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(), timeout=True)
    elif len(sys.argv) == 4 and sys.argv[1] == "--xterm":
        run(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(), xterm=True)
    elif len(sys.argv) == 3:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    else:
        raise SystemExit("usage: window_helper.py <scratch BitchX> <staged scratch wserv>\n"
                         "   or: window_helper.py --observe-legacy <scratch old BitchX>\n"
                         "   or: window_helper.py --timeout-only <scratch BitchX> <staged scratch wserv>")
