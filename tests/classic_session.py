#!/usr/bin/env python3
"""Exercise the full-screen client on a private tmux socket and loopback."""
import argparse
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from compat import utf8_locale

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("output", type=Path, help="new directory for synthetic terminal captures")
parser.add_argument("--rounds", type=int, default=2)
parser.add_argument("--seconds", type=int, default=6, help="minimum seconds per connection")
args = parser.parse_args()
if args.rounds < 2 or args.seconds < 1:
    parser.error("use at least two rounds and a positive duration")
binary = args.binary.resolve(strict=True)
out = args.output.resolve()
out.mkdir(mode=0o700)


def tmux(*cmd):
    return subprocess.check_output(["tmux", "-u", "-f", "/dev/null", "-S", str(home / "mux"),
                                    *cmd], cwd=home, env=env, timeout=5).decode()


def command(line):
    tmux("send-keys", "-l", line)
    tmux("send-keys", "Enter")


def capture(name, marker, size=None):
    end = time.monotonic() + 6
    while True:
        screen = tmux("capture-pane", "-p")
        if marker in screen or time.monotonic() >= end:
            break
        time.sleep(0.1)
    (out / (name + ".txt")).write_text(screen, encoding="utf-8")
    (out / (name + ".ansi")).write_text(tmux("capture-pane", "-pe"), encoding="utf-8")
    if size:
        actual = tmux("display-message", "-p", "#{pane_width}x#{pane_height}").strip()
        if actual != "%dx%d" % size or len(screen.splitlines()) != size[1]:
            raise AssertionError((name, actual, size))
        if screen.count("[Lake]") < 2 or "Tromsø 日本語 " + marker.split()[-1] not in screen:
            raise AssertionError((name, screen))
    if marker not in screen or "\ufffd" in screen:
        raise AssertionError((name, marker, screen))


def send(line):
    peer.sendall((line + "\r\n").encode())


def wait_for(prefix):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        line = wire.readline()
        if not line:
            raise RuntimeError("client disconnected")
        if line.startswith(prefix.encode()):
            return
    raise TimeoutError(prefix)


with tempfile.TemporaryDirectory(prefix="bx-classic-") as temp, socket.socket() as listener:
    home = Path(temp)
    env = dict(PATH=os.environ["PATH"], HOME=temp, LC_ALL=utf8_locale(), TERM="xterm",
               USER="guest", IRCUSER="guest", IRCNAME="Session check")
    scripts = home / ".BitchX/scripts"
    scripts.mkdir(parents=True)
    (home / ".bitchxrc").write_text("load classic.bx\n")
    (scripts / "classic.bx").write_text(
        "set CONNECT_DELAY 0\nset MAX_SERVER_RECONNECT 3\n"
        "alias stamp echo Session $0\non ^msg * {echo Note from $0: $1-}\n")
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(15)
    address = "127.0.0.1:" + str(listener.getsockname()[1])
    start = time.monotonic()
    pongs = 0
    try:
        tmux("new-session", "-d", "-x", "110", "-y", "32", "-s", "check",
             str(binary), "-A", "-n", "Lake", address)
        tmux("set-option", "status", "off")
        tmux("set-window-option", "remain-on-exit", "on")
        for r in range(args.rounds):
            peer, _ = listener.accept()
            with peer, peer.makefile("rb") as wire:
                peer.settimeout(10)
                wait_for("USER ")
                send(":loop.test 001 Lake :Welcome to the session check")
                send(":loop.test 004 Lake loop.test test iow ovbnt")
                send(":loop.test 376 Lake :End of MOTD")
                send(":Lake!guest@loop.test JOIN :#nord")
                send(":loop.test 353 Lake = #nord :@Lake lina kai")
                send(":loop.test 366 Lake #nord :End of names")
                send(":lina!u@loop.test PRIVMSG Lake :round-" + str(r))
                capture("hook-%02d" % r, "Note from lina: round-" + str(r))
                if r == 0:
                    command("/window new")
                started = time.monotonic()
                tick = 0
                while tick < 3 or time.monotonic() - started < args.seconds:
                    if tick < 3:
                        width, height = [(110, 32), (80, 24), (132, 40)][tick]
                        tmux("resize-window", "-x", str(width), "-y", str(height))
                        time.sleep(0.25)
                    token = "%02d-%03d" % (r, tick)
                    send(":kai!u@loop.test PRIVMSG #nord :Midnight sun · Tromsø 日本語 " + token)
                    send("PING :" + token)
                    wait_for("PONG " + token)
                    pongs += 1
                    if tick < 3:
                        command("/stamp " + token)
                        capture("round-%02d-%d" % (r, width), "Session " + token, (width, height))
                    tick += 1
                    time.sleep(1)
                print("Round", r + 1, "PONGs", pongs, "seconds", int(time.monotonic() - start),
                      flush=True)
                if r + 1 == args.rounds:
                    command("/quit session complete")
                    wait_for("QUIT ")
        for _ in range(50):
            if tmux("display-message", "-p", "#{pane_dead}:#{pane_dead_status}").strip() == "1:0":
                break
            time.sleep(0.1)
        else:
            raise AssertionError("no clean client exit")
        print("PASS clean exit")
    finally:
        if (home / "mux").exists():
            tmux("kill-server")
