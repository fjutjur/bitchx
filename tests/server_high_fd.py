#!/usr/bin/env python3
"""A server socket that select() cannot watch is refused, not registered.

Usage: python3 tests/server_high_fd.py source/BitchX
tests/force_high_fd.c is preloaded so that, once its flag file exists, the
client's new sockets get descriptors at or above FD_SETSIZE.  The server
is a loopback listener.
"""
import os
from pathlib import Path
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time

from compat import client_preload, compiler, preload_libs, report


binary = str(Path(sys.argv[1]).resolve())


def wait_for(output, marker, proc, seconds=8):
    end = time.monotonic() + seconds
    while marker not in output and proc.poll() is None and time.monotonic() < end:
        time.sleep(0.02)
    if marker not in output:
        raise AssertionError(output[-3000:].decode(errors="replace"))


with tempfile.TemporaryDirectory(prefix="bitchx-high-fd-") as td:
    root = Path(td)
    libs = preload_libs(root)
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if libs is None:
        report("SKIP", "LD_PRELOAD does not work here")
        sys.exit(77)
    if hard != resource.RLIM_INFINITY and hard < 1100:
        report("SKIP", f"open file limit {hard} is below FD_SETSIZE")
        sys.exit(77)
    library = root / "force-high-fd.so"
    subprocess.run(compiler() + ["-shared", "-fPIC", str(Path(__file__).with_name("force_high_fd.c")),
                                 "-o", str(library)] + libs, check=True)
    flag = root / "high-fd"
    home = root / "home"
    (home / ".BitchX").mkdir(parents=True)
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
    env.update(HOME=str(home), TERM="xterm", LD_PRELOAD=client_preload(binary, library),
               BX_TEST_HIGH_FD_FLAG=str(flag))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    resource.setrlimit(resource.RLIMIT_NOFILE,
                       (2048 if hard == resource.RLIM_INFINITY else min(hard, 2048), hard))
    try:
        proc = subprocess.Popen([binary, "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, env=env)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    output = bytearray()

    def read():
        while chunk := os.read(proc.stdout.fileno(), 4096):
            output.extend(chunk)

    def send(command):
        proc.stdin.write(command.encode() + b"\n")
        proc.stdin.flush()

    threading.Thread(target=read, daemon=True).start()
    try:
        send("/set auto_reconnect off")
        send("/echo high-fd-ready")
        wait_for(output, b"high-fd-ready", proc)
        flag.touch()
        send(f"/server 127.0.0.1:{port}")
        wait_for(output, f"Unable to connect to port {port} of server 127.0.0.1: Too many open files".encode(), proc)
        flag.unlink()
        send("/echo high-fd-done")
        wait_for(output, b"high-fd-done", proc)
        if proc.poll() is not None:
            raise AssertionError(output[-3000:].decode(errors="replace"))
        print("PASS a server socket at or above FD_SETSIZE is refused", flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        listener.close()
