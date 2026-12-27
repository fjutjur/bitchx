#!/usr/bin/env python3
"""Full-client regressions using only an ephemeral loopback IRC server.

Usage: python3 tests/network_regression.py /absolute/path/to/BitchX
No third-party Python modules, live IRC servers, or existing user config.
"""
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from compat import acknowledge, utf8_locale


BINARY = str(Path(sys.argv.pop(1)).resolve())


class Client:
    def __init__(self, *, measure_rss=False):
        self.temp = tempfile.TemporaryDirectory(prefix="bitchx-network-")
        self.path = Path(self.temp.name)
        (self.path / ".BitchX").mkdir(mode=0o700)
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        # Isolate only the child environment; never edit the user's profile.
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("IRC") and k not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(self.path), IRCLIB=str(self.path),
                   IRCPATH=str(self.path), TERM="xterm", LC_ALL=utf8_locale(),
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        # ASan retains freed blocks. Bound that growth only when the
        # test uses resident size to detect a leak.
        if measure_rss:
            env["ASAN_OPTIONS"] += ":quarantine_size_mb=1"
        self.output = bytearray()
        self.printed = threading.Event()
        self.waits = 0
        self.lines = queue.Queue()
        self.received = []
        self.process = subprocess.Popen(
            [BINARY, "-d", "-A", "-q", "-n", "bxreview",
             f"127.0.0.1:{self.port}"], cwd=self.path, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.reader = threading.Thread(target=self._read_output, daemon=True)
        self.reader.start()
        self.connection = None
        try:
            # The client makes its first connection CONNECT_DELAY seconds
            # after it starts.  Only that one is hurried.
            self.command("/set CONNECT_DELAY 0")
            self.connection, _ = self.listener.accept()
            self.command("/set CONNECT_DELAY 1")
            self.connection.settimeout(0.2)
            self.server_reader = threading.Thread(target=self._read_wire, daemon=True)
            self.server_reader.start()
            self.wait_wire(lambda line: line.startswith(b"USER "))
            self.send(b":test.local 001 bxreview :Welcome\r\n"
                      b":test.local 004 bxreview test.local test-1 iow ovbnt\r\n"
                      b":test.local 376 bxreview :End of MOTD\r\n")
            self.command("/set AUTO_RECONNECT OFF")
            self.command("/set FLOOD_PROTECTION OFF")
            self.barrier("ready")
        except BaseException:
            self.close()
            raise

    def _read_output(self):
        while True:
            data = self.process.stdout.read1(65536)
            if not data:
                return
            self.output.extend(data)
            self.printed.set()

    def _read_wire(self):
        pending = b""
        while True:
            try:
                data = self.connection.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                return
            if not data:
                return
            acknowledge(self.connection)
            pending += data
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                line = line.rstrip(b"\r")
                self.received.append(line)
                self.lines.put(line)

    def send(self, data):
        self.connection.sendall(data)

    def command(self, line):
        self.process.stdin.write(line.encode() + b"\n")
        self.process.stdin.flush()

    def wait_wire(self, predicate, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.process.poll() is not None:
                raise AssertionError(f"client exited {self.process.returncode}: "
                                     + self.output[-5000:].decode(errors="replace"))
            try:
                line = self.lines.get(timeout=0.1)
            except queue.Empty:
                continue
            if predicate(line):
                return line
        raise AssertionError("missing IRC response; output: "
                             + self.output[-5000:].decode(errors="replace"))

    def barrier(self, marker):
        # A command sent on stdin establishes that preceding client commands
        # have executed; a server PING establishes wire processing progress.
        self.command("/quote PING :" + marker)
        self.wait_wire(lambda line: line == b"PING :" + marker.encode())
        self.send(b"PING :" + marker.encode() + b"\r\n")
        self.wait_wire(lambda line: line.startswith(b"PONG ") and marker.encode() in line)
        self.wait_output(marker)

    def wait_output(self, marker, timeout=8):
        # Client output is collected by a separate thread, so progress on
        # the wire says nothing about what has reached self.output. Have the
        # client print a token after everything it has printed so far and
        # wait for it. The token is upper-cased by the client so that the
        # command itself can never be mistaken for it, and numbered because
        # markers are used again and begin like others.
        self.waits += 1
        token = f"stdout-{marker}-{self.waits}-end"
        self.command(f"/eval echo $toupper({token})")
        expected = token.upper().encode()
        end = time.monotonic() + timeout
        while True:
            self.printed.clear()
            if expected in self.output:
                break
            if self.process.poll() is not None:
                raise AssertionError(f"client exited {self.process.returncode}: "
                                     + self.output[-5000:].decode(errors="replace"))
            if time.monotonic() >= end:
                raise AssertionError("missing client output marker; output: "
                                     + self.output[-5000:].decode(errors="replace"))
            self.printed.wait(0.1)

    def close(self):
        if self.process.poll() is None:
            try:
                self.command("/quit regression complete")
                self.process.wait(timeout=4)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.process.kill()
                self.process.wait(timeout=4)
        if self.connection:
            self.connection.close()
        self.listener.close()
        self.reader.join(timeout=2)
        self.process.stdout.close()
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        self.temp.cleanup()


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def join_pending(self):
        c = self.client
        script = Path(__file__).resolve().parents[1] / "script" / "query.bx"
        (c.path / "query.bx").write_bytes(script.read_bytes())
        c.command("/load query.bx")
        c.command('/on #-nickname 77 "*" {quote NOTICE observer :nick $0 $1}')
        c.command("/query lina")
        c.barrier("query")
        c.send(b":bxreview!guest@h JOIN :#nord\r\n"
               b":test.local 353 bxreview = #nord :@bxreview +lina kai\r\n"
               b":test.local 353 bxreview = #nord :lina lee\r\n"
               b":test.local 366 bxreview #nord :End of names\r\n")
        c.wait_wire(lambda line: line.startswith(b"WHO #nord"))

    def check_query(self, target, hooks):
        c = self.client
        c.barrier("renamed")
        self.assertEqual([line for line in c.received
                          if line.startswith(b"NOTICE observer :nick ")],
                         [b"NOTICE observer :nick " + pair for pair in hooks])
        c.command("first reply")
        self.assertEqual(c.wait_wire(lambda line: line.startswith(b"PRIVMSG ")),
                         b"PRIVMSG " + target + b" :first reply")

    def test_query_nick_during_join(self):
        self.join_pending()
        self.client.send(b":lina!u@h NICK :lise\r\n"
                         b":test.local 352 bxreview #nord u h srv lise H :0 Person\r\n"
                         b":test.local 315 bxreview #nord :End of WHO\r\n")
        self.check_query(b"lise", [b"lina lise"])

    def test_query_nick_after_who_row(self):
        self.join_pending()
        self.client.send(b":test.local 352 bxreview #nord u h srv lina H :0 Person\r\n"
                         b":lina!u@h NICK :lise\r\n")
        self.check_query(b"lise", [b"lina lise"])

    def test_query_nick_twice(self):
        self.join_pending()
        self.client.send(b":lina!u@h NICK :lise\r\n"
                         b":lise!u@h NICK :liv\r\n")
        self.check_query(b"liv", [b"lina lise", b"lise liv"])

    def test_query_nick_after_part(self):
        self.join_pending()
        self.client.send(b":lina!u@h PART #nord :gone\r\n"
                         b":lina!u@h NICK :lise\r\n")
        self.check_query(b"lina", [])

    def test_query_nick_after_kick(self):
        self.join_pending()
        self.client.send(b":op!u@h KICK #nord lina :gone\r\n"
                         b":lina!u@h NICK :lise\r\n")
        self.check_query(b"lina", [])

    def test_query_nick_partial_match(self):
        self.join_pending()
        self.client.command("/query lin")
        self.client.barrier("shorter")
        self.client.send(b":lin!u@h NICK :other\r\n")
        self.check_query(b"lin", [])

    def test_query_nick_after_quit(self):
        self.join_pending()
        self.client.send(b":lina!u@h QUIT :gone\r\n"
                         b":lina!u@h NICK :lise\r\n")
        self.check_query(b"lina", [])

    def test_query_nick_outside_join(self):
        self.join_pending()
        self.client.send(b":lin!u@h NICK :prefix\r\n"
                         b":kai!u@h NICK :other\r\n"
                         b":test.local 315 bxreview #nord :End of WHO\r\n"
                         b":lina!u@h NICK :lise\r\n")
        self.check_query(b"lina", [])

    def test_malformed_protocol(self):
        lines = [b"", b"\r", b":", b":test.local", b":test.local CAP",
                 b":test.local CAP bxreview", b":test.local 004 bxreview",
                 b":test.local 302 bxreview :nick*x@y", b":test.local 329 bxreview #test",
                 b":test.local 329 bxreview #test 99999999999999999",
                 b":test.local 317 bxreview peer 42 99999999999999999 :idle"]
        for cmd in (b"PRIVMSG", b"NOTICE"):
            for value in (b"99999999999999999", b"-99999999999999999", b"", b"oops"):
                lines.append(b":peer!u@h " + cmd + b" bxreview :\x01UTC " + value + b"\x01")
        for command in (b"JOIN", b"MODE", b"KICK", b"NICK", b"TOPIC", b"INVITE", b"SILENCE"):
            lines.extend((b":peer!u@h " + command, b":peer!u@h " + command + b" :"))
        self.client.send(b"\r\n".join(lines) + b"\r\n")
        self.client.barrier("malformed-survived")

    def test_overlong_line_does_not_inject_tail(self):
        c = self.client
        c.send(b"x" * 4096 + b"PING :smuggled\r\nPING :after-long-line\r\n")
        c.wait_wire(lambda line: line.startswith(b"PONG ") and b"after-long-line" in line)
        self.assertFalse(any(b"smuggled" in line for line in c.received))

    def test_last_message_index_is_bounded(self):
        # An index outside the 11 kept entries means the newest one.
        c = self.client
        c.send(b":peer!u@h PRIVMSG bxreview :last-msg\r\n"
               b":peer!u@h NOTICE bxreview :last-notice\r\n")
        c.barrier("last-received")
        for name in ("lastmessage", "lastnotice"):
            for index in ("-1", "11"):
                c.command(f"/eval echo $toupper({name}{index}=${name}({index}))")
        c.barrier("last-shown")
        for name, text in (("LASTMESSAGE", "LAST-MSG"), ("LASTNOTICE", "LAST-NOTICE")):
            for index in ("-1", "11"):
                self.assertRegex(bytes(c.output), f"{name}{index}=[^\\n]*{text}".encode())

    def test_ansi_expansion_stays_bounded(self):
        c = self.client
        c.command("/set MANGLE_INBOUND ANSI")
        c.barrier("mangler-ready")
        # 8-bit CSI renders as three bytes; cursor movement expands still
        # further. Neither is allowed to overrun a MODE handler's buffer.
        c.send(b":peer!u@h MODE #test +k " + b"\x9b" * 1000 + b"\r\n")
        c.send(b":peer!u@h MODE #test +k " + b"\x1b[256C" * 20 + b"\r\n")
        c.barrier("expanded-survived")
        self.assertIn(b"Dropped a server line", c.output)

    def test_private_save_and_symlink_refusal(self):
        c = self.client
        settings = c.path / "saved-settings"
        c.command(f"/saveirc -all -file {settings}")
        c.barrier("settings-saved")
        self.assertTrue(settings.is_file())
        self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
        old = settings.read_bytes()
        self.assertTrue(old)
        link = c.path / "save-link"
        link.symlink_to(settings)
        c.command(f"/saveirc -all -file {link}")
        c.barrier("unsafe-save-refused")
        self.assertEqual(settings.read_bytes(), old)
        self.assertIn(b"Error opening", c.output)

    def victim(self, name):
        # A file some other program owns the meaning of: a private-file
        # write reached through a symlink must leave it exactly as it is.
        path = self.client.path / name
        path.write_bytes(b"keep\n")
        path.chmod(0o644)
        return path

    def assert_untouched(self, path):
        self.assertEqual(path.read_bytes(), b"keep\n")
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)

    def test_away_log_is_private(self):
        c = self.client
        log = c.path / ".BitchX" / "BitchX.away"
        log.write_bytes(b"earlier\n")
        log.chmod(0o644)
        c.command("/away testing")
        c.barrier("away-set")
        c.send(b":peer!u@h PRIVMSG bxreview :logged secret\r\n")
        c.barrier("message-logged")
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)
        data = log.read_bytes()
        self.assertTrue(data.startswith(b"earlier\nMsgLog started"), data)
        self.assertIn(b"logged secret", data)

    def test_away_log_refuses_symlink(self):
        c = self.client
        victim = self.victim("away-victim")
        (c.path / ".BitchX" / "BitchX.away").symlink_to(victim)
        c.command("/away testing")
        c.barrier("away-set")
        c.send(b":peer!u@h PRIVMSG bxreview :logged secret\r\n")
        c.barrier("message-not-logged")
        self.assert_untouched(victim)
        self.assertIn(b"Couldn't open logfile", c.output)

    def test_lastlog_file_is_private(self):
        c = self.client
        c.send(b":peer!u@h PRIVMSG bxreview :lastlog secret\r\n")
        c.barrier("message-shown")
        saved = c.path / "lastlog-saved"
        saved.write_bytes(b"earlier\n")
        saved.chmod(0o644)
        c.command(f"/lastlog -append -file {saved}")
        c.barrier("lastlog-appended")
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        data = saved.read_bytes()
        self.assertTrue(data.startswith(b"earlier\n"), data)
        self.assertIn(b"lastlog secret", data)
        c.command(f"/lastlog -file {saved}")
        c.barrier("lastlog-truncated")
        data = saved.read_bytes()
        self.assertFalse(data.startswith(b"earlier\n"), data)
        self.assertIn(b"lastlog secret", data)
        victim = self.victim("lastlog-victim")
        link = c.path / "lastlog-link"
        link.symlink_to(victim)
        for option in ("", "-append "):
            c.command(f"/lastlog {option}-file {link}")
        c.barrier("lastlog-refused")
        self.assert_untouched(victim)
        self.assertEqual(c.output.count(b"cannot open file"), 2)

    def test_url_list_is_private(self):
        c = self.client
        urls = c.path / ".BitchX" / "BitchX.url"
        urls.write_bytes(b"earlier\n")
        urls.chmod(0o644)
        c.command("/url http on")
        c.barrier("grab-on")
        c.send(b":peer!u@h PRIVMSG bxreview :see http://first.invalid/a\r\n")
        c.barrier("first-grabbed")
        c.command("/url save")
        c.barrier("urls-saved")
        self.assertEqual(urls.stat().st_mode & 0o777, 0o600)
        self.assertEqual(urls.read_bytes(),
                         b"earlier\npeer bxreview -- see http://first.invalid/a\n")
        self.assertEqual(c.output.count(b"Url list saved"), 1)
        victim = self.victim("url-victim")
        urls.unlink()
        urls.symlink_to(victim)
        c.send(b":peer!u@h PRIVMSG bxreview :see http://second.invalid/b\r\n")
        c.barrier("second-grabbed")
        c.command("/url save")
        c.barrier("url-save-refused")
        self.assert_untouched(victim)
        self.assertEqual(c.output.count(b"Url list saved"), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
