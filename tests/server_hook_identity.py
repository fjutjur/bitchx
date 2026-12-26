#!/usr/bin/env python3
"""Bounded RAW_IRC server-list lifetime tests with two loopback peers.

Usage: python3 tests/server_hook_identity.py /absolute/path/to/BitchX
Run only inside the release test sandbox; imports Client from network_regression.
"""
from collections import deque
import socket
import time
import unittest

from network_regression import Client


class Peer:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(8)
        self.port = self.listener.getsockname()[1]
        self.connection = None
        self.pending = b""
        self.lines = deque()

    def accept(self):
        self.connection, _ = self.listener.accept()
        self.connection.settimeout(0.2)
        self.wait_wire(lambda line: line.startswith(b"USER "))
        self.send(b":test.local 001 bxreview :Welcome\r\n"
                  b":test.local 004 bxreview test.local test-1 iow ovbnt\r\n"
                  b":test.local 376 bxreview :End of MOTD\r\n")

    def send(self, data):
        self.connection.sendall(data)

    def wait_wire(self, predicate, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            while self.lines:
                line = self.lines.popleft()
                if predicate(line):
                    return line
            try:
                data = self.connection.recv(65536)
            except socket.timeout:
                continue
            if not data:
                raise AssertionError("loopback connection closed before expected reply")
            self.pending += data
            while b"\n" in self.pending:
                line, self.pending = self.pending.split(b"\n", 1)
                self.lines.append(line.rstrip(b"\r"))
        raise AssertionError("missing IRC response from client")

    def close(self):
        if self.connection:
            self.connection.close()
        self.listener.close()


def wait_output(client, marker, timeout=8):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if marker in client.output:
            return
        if client.process.poll() is not None:
            break
        time.sleep(0.02)
    raise AssertionError(f"missing {marker!r}: {client.output[-5000:]!r}")


class ServerHookIdentityTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.peer = Peer()
        self.addCleanup(self.peer.close)
        c = self.client
        c.command(f"/server -add 127.0.0.1:{self.peer.port}")
        # Only this connection is made without the usual second's delay.
        c.command("/set CONNECT_DELAY 0")
        c.command("/server 1")
        self.peer.accept()
        c.command("/set CONNECT_DELAY 1")
        # The original connection is now a closed entry before this source.
        c.server_reader.join(timeout=5)
        self.assertFalse(c.server_reader.is_alive(), "old server was not closed")
        c.command("/set AUTO_RECONNECT OFF")
        c.command("/echo second-server-ready")
        wait_output(c, b"second-server-ready")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def test_delete_preceding_entry_keeps_current_source(self):
        c = self.client
        c.command('/on +RAW_IRC "* PING :shift-last" {server -delete 0}')
        c.command("/echo shift-hook-ready")
        wait_output(c, b"shift-hook-ready")
        self.peer.send(b"PING :shift-last\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and
                            b"shift-last" in line)
        wait_output(c, b"Deleting server [0]")
        c.command("/echo after-shift")
        wait_output(c, b"after-shift")

    def test_delete_preceding_entry_with_following_slot(self):
        c = self.client
        c.command("/server -add 127.0.0.1:1")
        c.command('/on +RAW_IRC "* PING :shift-middle" {server -delete 0;server -add 127.0.0.1:2}')
        c.command("/echo middle-hook-ready")
        wait_output(c, b"middle-hook-ready")
        self.peer.send(b"PING :shift-middle\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and
                            b"shift-middle" in line)
        wait_output(c, b"Deleting server [0]")

    def test_close_and_delete_source_stops_parsing(self):
        c = self.client
        c.command('/on +RAW_IRC "* PING :delete-source" {disconnect 1;server -delete 1}')
        c.command("/echo delete-hook-ready")
        wait_output(c, b"delete-hook-ready")
        self.peer.send(b"PING :delete-source\r\n")
        wait_output(c, b"Deleting server [1]")
        c.command("/echo after-source-delete")
        wait_output(c, b"after-source-delete")


    def test_eof_window_hook_deletes_preceding_entry(self):
        c = self.client
        c.command('/on +WINDOW "*Connection closed from*" {server -delete 0}')
        c.command("/echo eof-hook-ready")
        wait_output(c, b"eof-hook-ready")
        self.peer.close()
        wait_output(c, b"Deleting server [0]")
        c.command("/echo after-eof-shift")
        wait_output(c, b"after-eof-shift")

    def test_connecting_hook_deletes_target(self):
        c = self.client
        target = socket.socket()
        self.addCleanup(target.close)
        target.bind(("127.0.0.1", 0))
        target.listen(1)
        port = target.getsockname()[1]
        # The entry after it moves into its slot: nothing may reconnect to it.
        other = socket.socket()
        self.addCleanup(other.close)
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        c.command(f"/server -add 127.0.0.1:{port}")
        c.command(f"/server -add 127.0.0.1:{other.getsockname()[1]}")
        c.command("/set AUTO_RECONNECT ON")
        c.command("/set CONNECT_DELAY 0")
        # ^on: the hook must not see its own "added" message.
        c.command(f'/^on +WINDOW "*Connecting to port {port} of server*" {{server -delete 2}}')
        c.command("/echo connecting-hook-ready")
        wait_output(c, b"connecting-hook-ready")
        c.command("/server 2")
        wait_output(c, b"Deleting server [2]")
        c.command("/echo after-connecting-delete")
        wait_output(c, b"after-connecting-delete")
        # The deleted entry is not connected to, under its name or another.
        target.settimeout(1)
        with self.assertRaises(socket.timeout):
            target.accept()
        other.settimeout(3)
        with self.assertRaises(socket.timeout):
            other.accept()
        self.assertNotIn(f"Unable to connect to port {port}".encode(), c.output)
        self.peer.send(b"PING :after-connecting\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and
                            b"after-connecting" in line)

    def test_464_hook_preserves_registered_source(self):
        c = self.client
        c.command('/on +464 "*" {server -delete 0;server -add 127.0.0.1:2}')
        c.command("/echo password-hook-ready")
        wait_output(c, b"password-hook-ready")
        self.peer.send(b":test.local 464 bxreview :Password mismatch\r\n")
        wait_output(c, b"Deleting server [0]")
        c.command("/echo after-464")
        wait_output(c, b"after-464")
        self.assertNotIn(b"Password required for connection", c.output)
        self.peer.send(b"PING :after-464\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and
                            b"after-464" in line)

    def test_465_hook_deletes_the_original_source(self):
        c = self.client
        c.command("/server -add 127.0.0.1:1")
        c.command('/on +465 "*" {server -delete 0;server -add 127.0.0.1:2}')
        c.command("/echo banned-hook-ready")
        wait_output(c, b"banned-hook-ready")
        self.peer.send(b":test.local 465 bxreview :Banned\r\n")
        wait_output(c, b"Deleting server [0]")
        saved = c.path / "after-465.servers"
        c.command(f"/server -save {saved}")
        c.command("/echo after-465-save")
        wait_output(c, b"after-465-save")
        servers = saved.read_text()
        self.assertNotIn(f":{self.peer.port}", servers)
        self.assertIn(":1", servers)
        self.assertIn(":2", servers)

    # A failed write closes the connection as this hook does, and frees
    # what is queued for its replies.  Its use after that shows only in a
    # build with sanitizers; a further line sent shows as DISCONNECT.
    def closed_while_sending(self, pattern, command=None, line=None, close="disconnect"):
        c = self.client
        c.command("/set USERMODE +i")
        c.command('/on ^DISCONNECT "No Connection*" {echo sent-after-close}')
        c.command(f'/on +SEND_TO_SERVER "{pattern}" {{{close};echo hook-$toupper(closed)}}')
        c.command("/echo close-hook-ready")
        wait_output(c, b"close-hook-ready")
        self.closed_by(b"hook-CLOSED", command, line)

    def closed_by(self, marker, command, line=None):
        c = self.client
        start = len(c.output)
        if line:
            self.peer.send(line)
        else:
            c.command(command)
        wait_output(c, marker)
        c.command("/echo after-close")
        wait_output(c, b"after-close")
        self.assertNotIn(b"sent-after-close", c.output[start:])

    WELCOME = b":test.local 001 bxreview :Welcome\r\n"
    DELETE = "disconnect;server -delete 1"

    def test_connection_closed_while_userhost_is_sent(self):
        self.closed_while_sending("% % USERHOST a *", "/userhost a b c d e f g h")

    def test_server_deleted_while_userhost_is_sent(self):
        self.closed_while_sending("% % USERHOST a *", "/userhost a b c d e f g h",
                                  close=self.DELETE)

    def test_connection_closed_while_ison_is_sent(self):
        self.closed_while_sending("% % ISON *", "/ison " + "nick " * 150)

    def test_server_deleted_while_ison_is_sent(self):
        self.closed_while_sending("% % ISON *", "/ison " + "nick " * 150, close=self.DELETE)

    def test_connection_closed_while_welcome_is_handled(self):
        self.closed_while_sending("% % USERHOST *", line=self.WELCOME)

    def test_server_deleted_while_welcome_is_handled(self):
        self.closed_while_sending("% % USERHOST *", line=self.WELCOME, close=self.DELETE)

    def test_connection_closed_by_a_welcome_hook(self):
        c = self.client
        c.command("/set USERMODE +i")
        c.command('/on ^DISCONNECT "No Connection*" {echo sent-after-close}')
        c.command('/on +001 "*" {disconnect;echo hook-$toupper(closed)}')
        c.command("/echo welcome-hook-ready")
        wait_output(c, b"welcome-hook-ready")
        self.closed_by(b"hook-CLOSED", None, self.WELCOME)

    def test_connection_closed_by_a_userhost_command(self):
        # both nicks are known from the channel, so nothing is sent
        self.peer.send(b":bxreview!u@h JOIN :#c\r\n:one!u@h JOIN :#c\r\n"
                       b":two!u@h JOIN :#c\r\nPING :joined\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and b"joined" in line)
        self.closed_by(b"command-CLOSED",
                       "/userhost one two -cmd {disconnect;echo command-$toupper(closed)}")
        self.assertEqual(self.client.output.count(b"command-CLOSED"), 1)

    def test_hook_on_a_queued_line_deletes_a_server(self):
        # QUEUE_SENDS seconds between queued lines, also when the server
        # moves down the list while the first is being sent.
        c = self.client
        c.command("/set FLOOD_PROTECTION OFF")
        c.command("/set QUEUE_SENDS 2")
        c.command('/on +SEND_TO_SERVER "% % PRIVMSG % *" {push sent $utime();server -delete 0}')
        # /BACK queues one line for each channel on this kind of server
        self.peer.send(b":test.local 004 bxreview test.local 2.8/hybrid-6.0 iow ovbnt\r\n"
                       b":bxreview!u@h JOIN :#a\r\n:bxreview!u@h JOIN :#b\r\n"
                       b"PING :joined\r\n")
        self.peer.wait_wire(lambda line: line.startswith(b"PONG ") and b"joined" in line)
        c.command("/away lunch")
        c.command("/set SEND_AWAY_MSG ON")
        c.command("/back")
        self.peer.wait_wire(lambda line: line.startswith(b"PRIVMSG #"))
        self.peer.wait_wire(lambda line: line.startswith(b"PRIVMSG #"))
        c.command("/eval echo sent=$sent=")
        wait_output(c, b"sent=")
        c.command("/echo sent-shown")
        wait_output(c, b"sent-shown")
        times = bytes(c.output).split(b"sent=")[1].split(b"=")[0].split()
        # The client's own times: seconds and microseconds of each line.
        # It compares whole seconds, so two can be little more than one.
        first, second = (int(s) + int(u) / 1e6 for s, u in zip(times[::2], times[1::2]))
        self.assertGreater(second - first, 0.9, times)
        wait_output(c, b"Deleting server [0]")


if __name__ == "__main__":
    unittest.main(verbosity=2)
