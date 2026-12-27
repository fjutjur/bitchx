#!/usr/bin/env python3
"""Exercise pending IRC connects against loopback peers only.

Usage: python3 tests/nonblocking_runtime.py source/BitchX [--without-ssl]
Run from a configured build tree with NON_BLOCKING_CONNECTS enabled.
"""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import pty
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import termios
import threading
import time
import fcntl

from compat import cpu_seconds, own_port, require


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
parser.add_argument("--without-ssl", action="store_true")
parser.add_argument("--list", action="store_true", help="print the names of the cases")
parser.add_argument("cases", nargs="*", metavar="case")
args = parser.parse_args()


def wait_for(predicate, seconds=8, description="condition"):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {description}")


class Client:
    def __init__(self, home, cert=None):
        self.home = home
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        if cert:
            env["SSL_CERT_FILE"] = str(cert)
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-d", "-N", "-A", "-q", "review",
                                      "127.0.0.1:1"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        self.echo("ready")

    def _read(self):
        while chunk := os.read(self.proc.stdout.fileno(), 4096):
            self.output.extend(chunk)

    def send(self, command):
        self.proc.stdin.write(command.encode() + b"\n")
        self.proc.stdin.flush()

    def wait(self, marker, seconds=8):
        marker = marker if isinstance(marker, bytes) else marker.encode()
        wait_for(lambda: marker in self.output or self.proc.poll() is not None,
                 seconds, marker.decode(errors="replace"))
        if marker not in self.output:
            raise AssertionError(self.output[-6000:].decode(errors="replace"))

    def echo(self, marker):
        self.send(f"/echo nb-{marker}")
        self.wait(f"nb-{marker}", 3)

    def close(self):
        if self.proc.poll() is None:
            self.send("/quit")
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise AssertionError("/quit stalled")
        self.reader.join(2)
        if self.proc.returncode != 0:
            raise AssertionError(self.output[-6000:].decode(errors="replace"))
        require(b"ERROR: AddressSanitizer" not in self.output)
        require(b"runtime error:" not in self.output)
        self.proc.stdin.close()
        self.proc.stdout.close()

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.reader.join(2)
        self.proc.stdin.close()
        self.proc.stdout.close()


class TtyClient(Client):
    """Use a real terminal for tests that need two visible IRC windows."""
    def __init__(self, home, cert=None):
        self.home = home
        (home / ".BitchX").mkdir(parents=True, exist_ok=True)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), TERM="xterm", ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        if cert:
            env["SSL_CERT_FILE"] = str(cert)
        self.master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
        self.output = bytearray()
        self.proc = subprocess.Popen([args.binary, "-N", "-A", "-q", "review",
                                      "127.0.0.1:1"], stdin=slave, stdout=slave,
                                     stderr=slave, env=env)
        os.close(slave)
        self.reader = threading.Thread(target=self._read_tty, daemon=True)
        self.reader.start()
        self.echo("tty-ready")

    def _read_tty(self):
        while True:
            try:
                chunk = os.read(self.master, 4096)
            except OSError:
                return
            if not chunk:
                return
            self.output.extend(chunk)

    def send(self, command):
        os.write(self.master, command.encode() + b"\r")

    def close(self):
        if self.proc.poll() is None:
            self.send("/quit")
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                raise AssertionError("/quit stalled")
        self.reader.join(2)
        if self.proc.returncode != 0:
            raise AssertionError(self.output[-6000:].decode(errors="replace"))
        require(b"ERROR: AddressSanitizer" not in self.output)
        require(b"runtime error:" not in self.output)
        os.close(self.master)

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        os.close(self.master)
        self.reader.join(2)


class Peer:
    def __init__(self, context=None, mode="normal", port=0):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Not left to the system: a case may close it and bind it again.
        self.listener.bind(("127.0.0.1", port or own_port()))
        self.listener.listen(1)
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.context = context
        self.mode = mode
        self.accepted = threading.Event()
        self.registered = threading.Event()
        self.done = threading.Event()
        self.gate = threading.Event()
        self.handshake_started = threading.Event()
        self.data = bytearray()
        self.error = None
        self.conn = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.listener.accept()
            self.conn = conn
            self.accepted.set()
            conn.settimeout(30)
            if self.mode == "close":
                return
            if self.context:
                if self.mode == "tls-stall":
                    while chunk := conn.recv(4096):
                        self.data.extend(chunk)
                    return
                if self.mode == "tls-gate":
                    if not conn.recv(1, socket.MSG_PEEK):
                        return
                    self.handshake_started.set()
                    if not self.gate.wait(8):
                        return
                conn = self.context.wrap_socket(conn, server_side=True)
                self.conn = conn
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                self.data.extend(chunk)
                if self.mode != "silent" and b"USER " in self.data and not self.registered.is_set():
                    conn.sendall(b":localhost 001 review :Welcome\r\n"
                                 b":localhost 004 review localhost test-1 iow ovbnt\r\n"
                                 b":localhost 376 review :End of MOTD\r\n")
                    self.registered.set()
        except (OSError, ssl.SSLError) as exc:
            self.error = str(exc)
        finally:
            if self.conn:
                self.conn.close()
            self.listener.close()
            self.done.set()

    def send(self, line):
        require(self.conn and self.registered.is_set())
        self.conn.sendall(line)

    def close(self):
        self.done.set()
        self.gate.set()
        if self.conn:
            try:
                self.conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.listener.close()
        self.thread.join(8)
        require(not self.thread.is_alive(), "peer thread stalled")


class Pending:
    """Keep a loopback accept queue full so the client's SYN stays pending."""
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.fillers = []
        for _ in range(8):
            sock = socket.socket()
            sock.setblocking(False)
            result = sock.connect_ex(("127.0.0.1", self.port))
            require(result in (0, errno.EINPROGRESS, errno.EALREADY), result)
            self.fillers.append(sock)
        probe = socket.socket()
        probe.setblocking(False)
        result = probe.connect_ex(("127.0.0.1", self.port))
        require(result == errno.EINPROGRESS, result)
        require(not select.select([], [probe], [], 0.25)[1], "accept queue was not full")
        self.fillers.append(probe)

    def close(self):
        for sock in self.fillers:
            sock.close()
        self.listener.close()


class LatePeer(Pending):
    """A server whose accept queue is full until release(): a connect to
    it stays pending, then completes on a SYN retransmission."""
    def __init__(self):
        super().__init__()
        self.ports = {sock.getsockname()[1] for sock in self.fillers}
        self.released = threading.Event()
        self.registered = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def release(self):
        self.released.set()

    def _serve(self):
        if not self.released.wait(20):
            return
        self.listener.settimeout(10)
        try:
            while True:
                conn, peer = self.listener.accept()
                if peer[1] not in self.ports:
                    break
                conn.close()
            conn.settimeout(10)
            data = b""
            while chunk := conn.recv(4096):
                data += chunk
                if b"USER " in data and not self.registered.is_set():
                    conn.sendall(b":late 001 review :Welcome\r\n"
                                 b":late 376 review :End of MOTD\r\n")
                    self.registered.set()
        except OSError:
            pass

    def close(self):
        self.released.set()
        super().close()
        self.thread.join(12)


def unused_port():
    """A port that refuses connections: bound until this script ends, so
    that no other test is given it, and not listening."""
    sock = socket.socket()
    held.append(sock)
    sock.bind(("127.0.0.1", 0))
    return sock.getsockname()[1]


held = []


def case_refused_silent_closed(root):
    c = Client(root / "refused")
    try:
        port = unused_port()
        c.send("/set auto_reconnect off")
        c.send("/set connect_timeout 10")
        c.send(f"/server 127.0.0.1:{port}")
        c.wait(f"Unable to connect to port {port}", 3)
        before = cpu_seconds(c.proc.pid)
        time.sleep(0.4)
        require(cpu_seconds(c.proc.pid) - before < 0.25, "refused socket kept the event loop busy")
        c.echo("refused-responsive")
        for mode in ("silent", "close"):
            p = Peer(mode=mode)
            c.send("/set connect_timeout 2")
            c.send(f"/server +127.0.0.1:{p.port}")
            require(p.accepted.wait(6), mode)
            c.echo(f"{mode}-responsive")
            if mode == "close":
                require(p.done.wait(3), "closing peer did not close")
            p.close()
        print("PASS refused, silent and immediate-close peers keep input responsive")
    finally:
        c.close()


def case_refused_hook(root):
    replacement = Peer()
    c = Client(root / "refused-hook")
    try:
        refused = unused_port()
        c.send('/^on ^window "*Unable to connect to port*" '
               f'{{disconnect 1;server -delete 1;server 127.0.0.1:{replacement.port}}}')
        c.send(f"/server 127.0.0.1:{refused}")
        if not replacement.registered.wait(6):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        replacement.send(b"PING :after-refused-hook\r\n")
        wait_for(lambda: b"PONG after-refused-hook" in replacement.data, 3,
                 "replacement server PONG")
        c.echo("refused-hook-survived")
        print("PASS refused-connect diagnostic hook may replace its server")
    finally:
        c.close()
        replacement.close()


def case_pending_timeout(root):
    pending, fallback = Pending(), Peer()
    c = Client(root / "timeout")
    try:
        c.send("/set connect_timeout 2")
        c.send("/set connect_delay 0")
        c.send("/set max_server_reconnect 1")
        c.send(f"/server -ADD 127.0.0.1:{pending.port}")
        c.send(f"/server -ADD 127.0.0.1:{fallback.port}")
        c.send(f"/server 127.0.0.1:{pending.port}")
        c.wait(f"Connecting to port {pending.port}")
        c.echo("pending-responsive")
        before = cpu_seconds(c.proc.pid)
        time.sleep(0.4)
        require(cpu_seconds(c.proc.pid) - before < 0.25, "pending socket kept the event loop busy")
        if not fallback.registered.wait(9):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        print("PASS pending TCP connect stays responsive and fails over at CONNECT_TIMEOUT")
    finally:
        c.close()
        pending.close()
        fallback.close()


def case_pending_commands(root):
    pending, other = Pending(), Peer()
    c = Client(root / "commands")
    try:
        c.send("/set connect_timeout 5")
        c.send(f"/server +127.0.0.1:{pending.port}")
        c.wait(f"Connecting to port {pending.port}")
        c.send(f"/server +127.0.0.1:{pending.port}")
        c.echo("repeat-responsive")
        c.send(f"/server 127.0.0.1:{other.port}")
        if not other.registered.wait(6):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        c.echo("switch-responsive")
        c.send("/disconnect 1")
        c.echo("disconnect-responsive")
        print("PASS repeated pending /server, switch to B, and /disconnect")
    finally:
        c.close()
        pending.close()
        other.close()


def case_two_servers(root):
    connected, pending = Peer(), Pending()
    c = Client(root / "two-servers")
    try:
        c.send(f"/server +127.0.0.1:{connected.port}")
        if not connected.registered.wait(6):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        c.send("/window new")
        c.echo("second-window")
        c.send(f"/window server 127.0.0.1:{pending.port}")
        c.wait(f"Connecting to port {pending.port}")
        if connected.done.is_set():
            raise AssertionError((connected.error, c.output[-6000:]))
        connected.send(b"PING :while-pending\r\n")
        wait_for(lambda: b"PONG while-pending" in connected.data, 4,
                 "PONG on connected server while another connect is pending")
        c.echo("two-server-responsive")
        print("PASS connected server answers PING while another is pending")
    finally:
        c.close()
        connected.close()
        pending.close()


def case_status_hook_deletes_tls_target(root):
    """A STATUS_UPDATE hook tries to delete a TLS server while it connects.
    Its socket must not end up in a plaintext entry made in its place."""
    target = socket.socket()
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    port = target.getsockname()[1]
    c = TtyClient(root / "status-hook")
    try:
        c.send(f"/server -add 127.0.0.1:+{port}")
        c.send(f'/^on +WINDOW "*Connecting to port {port} of server*" {{@armed = 1}}')
        c.send("/^on ^STATUS_UPDATE * {if (armed) {@armed = 0;server -delete 1}}")
        c.echo("status-hook-ready")
        c.send("/server 1")
        target.settimeout(3)
        conn, _ = target.accept()
        conn.settimeout(2)
        data = b""
        try:
            while chunk := conn.recv(4096):
                data += chunk
        except socket.timeout:
            pass
        conn.close()
        # The entry is still TLS: a handshake, never a plaintext NICK or USER.
        if not data.startswith(b"\x16") or b"USER " in data:
            raise AssertionError(data[:200])
        c.echo("status-hook-done")
        print("PASS a status hook cannot turn a connecting TLS server into plaintext")
    finally:
        c.close()
        target.close()


def case_status_hook_pauses(root):
    """A STATUS_UPDATE hook that waits runs the event loop with the connect
    pending: by then it must be set up, or it expires or closes server 0."""
    peer = Peer()
    c = TtyClient(root / "status-pause")
    try:
        c.send("/set CONNECT_TIMEOUT 10")
        c.send(f'/^on +WINDOW "*Connecting to port {peer.port} of server*" {{@armed = 1}}')
        c.send("/^on ^STATUS_UPDATE * {if (armed) {@armed = 0;pause 0.1}}")
        c.echo("status-pause-ready")
        c.send(f"/server +127.0.0.1:{peer.port}")
        if not peer.registered.wait(6):
            raise AssertionError(c.output[-3000:].decode(errors="replace"))
        c.echo("status-pause-done")
        print("PASS a status hook that waits does not expire a pending connect")
    finally:
        c.close()
        peer.close()


def case_delete_shifts_pending_change(root):
    """A pending server change keeps the old server's refnum.  Deleting an
    entry before both moves them down a slot; the reference must move too,
    or the old server is never closed when the new one connects."""
    old, late = Peer(), LatePeer()
    c = Client(root / "delete-shift")
    try:
        c.send(f"/server 127.0.0.1:{old.port}")
        if not old.registered.wait(6):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        c.send(f"/server 127.0.0.1:{late.port}")
        c.wait(f"Connecting to port {late.port}")
        c.send("/server -delete 0")
        c.wait("Deleting server [0]")
        late.release()
        if not late.registered.wait(10):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        require(old.done.wait(5), "the old server was not closed when the new one connected")
        c.echo("delete-shift-done")
        print("PASS deleting an earlier entry keeps a pending change's old server")
    finally:
        c.close()
        old.close()
        late.close()


def case_pending_exit(root):
    pending = Pending()
    c = Client(root / "exit")
    try:
        c.send(f"/server 127.0.0.1:{pending.port}")
        c.wait(f"Connecting to port {pending.port}")
        c.close()
        print("PASS /quit exits during pending TCP connect")
    finally:
        if c.proc.poll() is None:
            c.kill()
        pending.close()


def case_pending_detach_rejected(root):
    pending = Pending()
    home = root / "detach-rejected"
    c = Client(home)
    pid = c.proc.pid
    try:
        c.send(f"/server 127.0.0.1:{pending.port}")
        c.wait(f"Connecting to port {pending.port}")
        c.send("/detach")
        c.wait("Native detach is unavailable; run BitchX inside tmux or screen.")
        c.echo("detach-rejected-responsive")
        require(c.proc.pid == pid and c.proc.poll() is None)
        require(not (home / ".BitchX" / "screens").exists())
        require(not (home / ".BitchX" / "pid.review").exists())
        print("PASS /detach is rejected and input continues during pending TCP connect")
    finally:
        c.close()
        pending.close()


class ReconnectPeer:
    def __init__(self, mode):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(3)
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.mode = mode
        self.second = threading.Event()
        self.received = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            for attempt in range(2):
                conn, _ = self.listener.accept()
                with conn:
                    conn.settimeout(5)
                    wire = bytearray()
                    while b"USER " not in wire:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        wire.extend(chunk)
                    self.received.append(bytes(wire))
                    if attempt == 1:
                        self.second.set()
                        return
                    conn.sendall(b":localhost 001 review :Welcome\r\n"
                                 b":localhost 004 review localhost test-1 iow ovbnt\r\n"
                                 b":localhost 376 review :End of MOTD\r\n")
                    time.sleep(0.1)
                    if self.mode == "error":
                        conn.sendall(b"ERROR :test close\r\n")
                    elif self.mode == "kill":
                        conn.sendall(b":localhost KILL review :test kill\r\n")
        except OSError:
            pass
        finally:
            self.listener.close()

    def close(self):
        self.listener.close()
        self.thread.join(8)
        require(not self.thread.is_alive(), "reconnect peer stalled")


def case_reconnect(root):
    for mode in ("close", "error", "kill"):
        p = ReconnectPeer(mode)
        c = Client(root / f"reconnect-{mode}")
        try:
            c.send("/set connect_delay 0")
            c.send("/set max_server_reconnect 3")
            c.send(f"/server 127.0.0.1:{p.port}")
            if not p.second.wait(7):
                raise AssertionError((mode, c.output[-6000:]))
            require(all(b"USER " in wire for wire in p.received))
            print(f"PASS reconnect after {mode}")
        finally:
            c.close()
            p.close()


def case_connect_hooks(root):
    first, second = Peer(), Peer()
    c = Client(root / "connect-hook")
    try:
        c.send(f'/^on ^connect "127.0.0.1 {first.port} *" '
               f'{{server 127.0.0.1:{second.port}}}')
        c.send(f"/server 127.0.0.1:{first.port}")
        if not second.registered.wait(7):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        c.echo("connect-hook-survived")
        print("PASS CONNECT hook can switch servers during registration")
    finally:
        c.close()
        first.close()
        second.close()


def case_disconnect_hook(root):
    first, second = Peer(), Peer()
    c = Client(root / "disconnect-hook")
    try:
        c.send('/^on ^disconnect "Killed by *" '
               f'{{server 127.0.0.1:{second.port}}}')
        c.send(f"/server 127.0.0.1:{first.port}")
        if not first.registered.wait(6):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        first.send(b":localhost KILL review :hook test\r\n")
        if not second.registered.wait(7):
            raise AssertionError(c.output[-6000:].decode(errors="replace"))
        c.echo("disconnect-hook-survived")
        print("PASS DISCONNECT hook can switch servers during KILL")
    finally:
        c.close()
        first.close()
        second.close()


def case_plus_tls_refusal_keeps_plain(root):
    cert, context = certificate(root)
    plain = Peer()
    rejected = Peer(context=context)
    c = Client(root / "plus-refusal")
    try:
        c.send("/set connect_delay 0")
        c.send("/set max_server_reconnect 3")
        c.send(f"/server 127.0.0.1:{plain.port}")
        if not plain.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        c.send(f"/server -SSL +127.0.0.1:{rejected.port}:secret")
        if args.without_ssl:
            c.wait(b"built without TLS")
            require(not rejected.accepted.is_set())
        else:
            c.wait(f"TLS: refusing 127.0.0.1:{rejected.port}: ".encode())
            require(rejected.accepted.wait(6))
            require(not rejected.data, rejected.data)
        require(not plain.done.is_set(), "TLS refusal closed the existing plaintext server")
        plain.send(b"PING :after-tls-refusal\r\n")
        wait_for(lambda: b"PONG after-tls-refusal" in plain.data, 3,
                 "plaintext PONG after TLS refusal")
        port = plain.port
        plain.close()
        restarted = Peer(port=port)
        try:
            if not restarted.registered.wait(7):
                raise AssertionError(c.output[-6000:])
            print("PASS /server -SSL +refused keeps plaintext server and reconnects after restart")
        finally:
            restarted.close()
    finally:
        c.close()
        plain.close()
        rejected.close()


def case_pending_window_order(root):
    cert, context = certificate(root)
    slow, fast = Peer(context=context, mode="tls-gate"), Peer()
    c = Client(root / "pending-order", cert=cert)
    try:
        c.send(f"/server -SSL +127.0.0.1:{slow.port}")
        if not slow.handshake_started.wait(5):
            raise AssertionError(c.output[-6000:])
        c.send(f"/server +127.0.0.1:{fast.port}")
        if not fast.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        slow.gate.set()
        require(slow.done.wait(5), "superseded TLS handshake was left open")
        c.send("/quote PING :newer-request-wins")
        wait_for(lambda: b"PING :newer-request-wins" in fast.data, 3,
                 "newer server receives current-window command")
        require(not slow.registered.is_set(), "superseded TLS server registered")
        print("PASS newer /server + request cancels older pending same-window connect")
    finally:
        c.close()
        slow.close()
        fast.close()


def case_repeat_pending_tls(root):
    cert, context = certificate(root)
    old, slow = Peer(), Peer(context=context, mode="tls-gate")
    c = Client(root / "repeat-pending-tls", cert=cert)
    try:
        c.send(f"/server 127.0.0.1:{old.port}")
        if not old.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        c.send(f"/server -SSL +127.0.0.1:{slow.port}")
        if not slow.handshake_started.wait(5):
            raise AssertionError(c.output[-6000:])
        c.send(f"/server -SSL +127.0.0.1:{slow.port}")
        c.echo("repeat-tls-responsive")
        require(not old.done.is_set(), "repeated pending TLS request stole the old window")
        old.send(b"PING :repeat-tls-pending\r\n")
        wait_for(lambda: b"PONG repeat-tls-pending" in old.data, 3,
                 "old server PONG while TLS handshake is pending")
        slow.gate.set()
        if not slow.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        print("PASS repeated /server +TLS does not move window before verification")
    finally:
        c.close()
        old.close()
        slow.close()


def case_independent_windows(root):
    cert, context = certificate(root)
    slow, fast = Peer(context=context, mode="tls-gate"), Peer()
    c = TtyClient(root / "independent-windows", cert=cert)
    try:
        c.send("/window new")
        c.send("/window goto 1")
        c.echo("window-one")
        c.send(f"/window server 127.0.0.1:+{slow.port}")
        if not slow.handshake_started.wait(5):
            raise AssertionError(c.output[-6000:])
        c.send("/window goto 2")
        c.echo("window-two")
        c.send(f"/server +127.0.0.1:{fast.port}")
        if not fast.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        slow.gate.set()
        if not slow.registered.wait(6):
            raise AssertionError(c.output[-6000:])
        c.send("/quote PING :window-two")
        wait_for(lambda: b"PING :window-two" in fast.data, 3,
                 "window two remains on fast server")
        c.send("/window goto 1")
        c.echo("back-to-window-one")
        c.send("/quote PING :window-one")
        wait_for(lambda: b"PING :window-one" in slow.data, 3,
                 "window one retains its pending server")
        print("PASS pending requests for separate windows remain independent")
    finally:
        c.close()
        slow.close()
        fast.close()


def certificate(root):
    cert, key = root / "cert.pem", root / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-addext",
                    "subjectAltName=DNS:localhost,IP:127.0.0.1", "-keyout", str(key),
                    "-out", str(cert)], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return cert, context


def case_tls(root):
    cert, context = certificate(root)
    for mode in ("tls-stall", "close"):
        p = Peer(context=context, mode=mode)
        c = Client(root / f"tls-{mode}", cert=cert)
        try:
            c.send("/set connect_timeout 2")
            c.send(f"/server 127.0.0.1:+{p.port}:secret")
            require(p.accepted.wait(6), mode)
            c.echo(f"tls-{mode}-responsive")
            if mode == "tls-stall":
                require(p.done.wait(7), "stalled TLS handshake did not time out")
            else:
                require(p.done.wait(4))
            require(b"PASS secret" not in p.data and b"USER " not in p.data)
        finally:
            c.close()
            p.close()
    print("PASS slow and mid-handshake-close TLS peers keep input responsive")

    for trusted in (False, True):
        p = Peer(context=context)
        c = Client(root / f"tls-trust-{trusted}", cert=cert if trusted else None)
        try:
            c.send(f"/server 127.0.0.1:+{p.port}:secret")
            if trusted:
                if not p.registered.wait(6):
                    raise AssertionError((p.error, c.output[-6000:]))
                require(b"PASS secret" in p.data)
            else:
                c.wait(f"TLS: refusing 127.0.0.1:{p.port}: ".encode())
                require(not p.data)
        finally:
            c.close()
            p.close()
    print("PASS TLS verification gates registration and credentials")

    # A self-signed peer is allowed only when its leaf fingerprint is pinned.
    p = Peer(context=context)
    pin_home = root / "tls-pin"
    (pin_home / ".BitchX").mkdir(parents=True)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    (pin_home / ".BitchX" / "tls_pins").write_text(
        f"127.0.0.1 {p.port} {fingerprint}\n")
    c = Client(pin_home)
    try:
        c.send(f"/server 127.0.0.1:+{p.port}:pinned-secret")
        if not p.registered.wait(6):
            raise AssertionError((p.error, c.output[-6000:]))
        require(b"PASS pinned-secret" in p.data)
        print("PASS pinned self-signed TLS peer registers after verification")
    finally:
        c.close()
        p.close()


CASES = {
    "refused-silent-closed": case_refused_silent_closed,
    "refused-hook": case_refused_hook,
    "pending-timeout": case_pending_timeout,
    "pending-commands": case_pending_commands,
    "two-servers": case_two_servers,
    "status-hook-deletes-tls-target": case_status_hook_deletes_tls_target,
    "status-hook-pauses": case_status_hook_pauses,
    "delete-shifts-pending-change": case_delete_shifts_pending_change,
    "pending-exit": case_pending_exit,
    "pending-detach-rejected": case_pending_detach_rejected,
    "reconnect": case_reconnect,
    "connect-hooks": case_connect_hooks,
    "disconnect-hook": case_disconnect_hook,
    "plus-tls-refusal-keeps-plain": case_plus_tls_refusal_keeps_plain,
    "pending-window-order": case_pending_window_order,
    "repeat-pending-tls": case_repeat_pending_tls,
    "independent-windows": case_independent_windows,
    "tls": case_tls,
}
NEED_TLS = {
    "status-hook-deletes-tls-target",
    "pending-window-order",
    "repeat-pending-tls",
    "independent-windows",
    "tls",
}


def main():
    cases = [name for name in CASES if not (args.without_ssl and name in NEED_TLS)]
    if args.list:
        print("\n".join(cases))
        return
    with tempfile.TemporaryDirectory(prefix="bitchx-nonblocking-") as temp:
        for name in args.cases or cases:
            CASES[name](Path(temp))


if __name__ == "__main__":
    main()
