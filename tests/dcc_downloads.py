#!/usr/bin/env python3
"""Loopback DCC download regressions. Usage: dcc_downloads.py /path/to/BitchX."""
import errno
import os
import select
import socket
import struct
import time
import unittest

from compat import cpu_seconds
from network_regression import Client  # consumes binary path from argv


class PendingDCC:
    """Own a full loopback accept queue so the next TCP connect must wait."""
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.fillers = []
        for _ in range(8):
            sock = socket.socket()
            sock.setblocking(False)
            result = sock.connect_ex(self.listener.getsockname())
            if result not in (0, errno.EINPROGRESS, errno.EALREADY):
                raise AssertionError(f"filler connect returned {result}")
            self.fillers.append(sock)
        probe = socket.socket()
        probe.setblocking(False)
        result = probe.connect_ex(self.listener.getsockname())
        if result != errno.EINPROGRESS:
            raise AssertionError(f"probe connect returned {result}")
        if select.select([], [probe], [], 0.25)[1]:
            raise AssertionError("DCC accept queue was not full")
        self.fillers.append(probe)

    def close(self):
        for sock in self.fillers:
            sock.close()
        self.listener.close()


class Downloads(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.client.close)
        self.client.command(f"/set DCC_DLDIR {self.client.path}")
        self.client.barrier("dcc-dir")

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-5000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def listener(self):
        s = socket.socket()
        self.addCleanup(s.close)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        s.settimeout(3)
        return s

    def offer(self, name, listener, size):
        port = listener.getsockname()[1]
        self.client.send(f":peer!u@h PRIVMSG bxreview :\x01DCC SEND {name} 2130706433 {port} {size}\x01\r\n".encode())
        return port

    def send_file(self, listener, payload, ack):
        sock, _ = listener.accept()
        with sock:
            sock.settimeout(3)
            sock.sendall(payload)
            data = sock.recv(4)
            self.assertEqual(data, struct.pack("!I", ack))

    def test_manual_get_payload_and_ack(self):
        c = self.client
        listener = self.listener()
        payload = b"dcc payload\x00with bytes"
        self.offer("manual.bin", listener, len(payload))
        c.barrier("manual-offer")
        c.command("/dcc get peer manual.bin")
        self.send_file(listener, payload, len(payload))
        self.assertEqual((c.path / "manual.bin").read_bytes(), payload)

    def test_exempt_nick_with_autoget_off(self):
        c = self.client
        # Leave DCC_AUTOGET at its startup value. A manual GET also
        # proves that the client accepted the offer for later use.
        cases = (("before.bin", None, False),
                 ("exempt.bin", "/dcc exempt +peer", True),
                 ("after.bin", "/dcc exempt peer", False))
        for name, command, automatic in cases:
            with self.subTest(name=name):
                if command:
                    c.command(command)
                    c.barrier("setting-" + name)
                listener = self.listener()
                self.offer(name, listener, 4)
                c.barrier("offer-" + name)
                if not automatic:
                    self.assertFalse(select.select([listener], [], [], 0)[0])
                    self.assertFalse((c.path / name).exists())
                    c.command("/dcc get peer " + name)
                self.send_file(listener, b"data", 4)
                self.assertEqual((c.path / name).read_bytes(), b"data")

    def test_backlog_stalled_dcc_connect_times_out_and_recovers(self):
        c = self.client
        c.command("/set CONNECT_TIMEOUT 2")
        c.barrier("dcc-timeout-setting")
        pending = PendingDCC()
        self.addCleanup(pending.close)
        self.offer("backlog.bin", pending.listener, 4)
        c.barrier("backlog-offer")
        start = time.monotonic()
        c.command("/dcc get peer backlog.bin")
        before = cpu_seconds(c.process.pid)
        time.sleep(0.4)
        self.assertLess(cpu_seconds(c.process.pid) - before, 0.25, "pending DCC used a busy loop")
        c.barrier("backlog-timeout-responsive")
        elapsed = time.monotonic() - start
        self.assertGreater(elapsed, 1, "DCC connect did not actually stall")
        self.assertLess(elapsed, 5, "DCC connect exceeded CONNECT_TIMEOUT")
        self.assertIn(b"Unable to create connection", c.output)
        listed_from = len(c.output)
        c.command("/dcc list")
        c.barrier("backlog-list")
        self.assertNotIn(b"backlog.bin", c.output[listed_from:], "failed DCC remained listed")
        self.assertFalse((c.path / "backlog.bin").exists())
        listener = self.listener()
        payload = b"recovered"
        self.offer("after-backlog.bin", listener, len(payload))
        c.barrier("after-backlog-offer")
        c.command("/dcc get peer after-backlog.bin")
        self.send_file(listener, payload, len(payload))
        self.assertEqual((c.path / "after-backlog.bin").read_bytes(), payload)

    def test_zero_and_broadcast_offers_ignored(self):
        c = self.client
        c.command("/set DCC_AUTOGET ON")
        c.barrier("address-settings")
        for kind, address in (("CHAT chat", 0), ("CHAT chat", 4294967295),
                              ("SEND none.bin", 0), ("SEND broadcast.bin", 4294967295)):
            listener = self.listener()
            port = listener.getsockname()[1]
            size = " 4" if kind.startswith("SEND") else ""
            c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC {kind} {address} {port}{size}\x01\r\n".encode())
            c.barrier(f"offer-{address}-{kind.split()[1]}")
        self.assertEqual(c.output.count(b"Handshake ignored because of privileged port or zero or broadcast address"), 4,
                         c.output[-3000:])
        listed_from = len(c.output)
        c.command("/dcc list")
        c.barrier("address-list")
        listed = bytes(c.output[listed_from:])
        for name in (b"chat", b"none.bin", b"broadcast.bin"):
            self.assertNotIn(name, listed)

    def test_unsafe_destinations_refused(self):
        c = self.client
        c.command("/set DCC_AUTOGET ON")
        c.command("/set DCC_AUTORENAME OFF")
        c.barrier("unsafe-settings")
        target = c.path / "target"
        target.write_bytes(b"keep")
        (c.path / "symlink.bin").symlink_to(target)
        os.link(target, c.path / "hardlink.bin")
        os.mkfifo(c.path / "fifo.bin")
        for name in ("symlink.bin", "hardlink.bin", "fifo.bin"):
            listener = self.listener()
            self.offer(name, listener, 7)
            c.barrier("unsafe-" + name)
            listener.settimeout(0.25)
            with self.assertRaises(socket.timeout):
                listener.accept()
            self.assertEqual(target.read_bytes(), b"keep")
        self.assertTrue((c.path / "fifo.bin").is_fifo())

    def test_auto_rename_exhausts_1000_candidates(self):
        c = self.client
        c.command("/set DCC_AUTOGET ON")
        c.command("/set DCC_AUTORENAME ON")
        c.barrier("rename-settings")
        (c.path / "occupied.bin").write_bytes(b"keep")
        for i in range(1000):
            (c.path / f"{i:03d}.occupied.bin").write_bytes(b"x")
        listener = self.listener()
        self.offer("occupied.bin", listener, 7)
        c.barrier("rename-exhausted")
        listener.settimeout(0.25)
        with self.assertRaises(socket.timeout):
            listener.accept()
        self.assertEqual((c.path / "occupied.bin").read_bytes(), b"keep")
        self.assertIn(b"no free filename", c.output)

    def test_auto_resume_waits_for_accept_and_appends(self):
        c = self.client
        c.command("/set DCC_AUTOGET ON")
        c.command("/set DCC_AUTORENAME OFF")
        c.command("/set DCC_AUTORESUME ON")
        c.barrier("resume-settings")
        (c.path / "resume.bin").write_bytes(b"old")
        listener = self.listener()
        port = self.offer("resume.bin", listener, 6)
        line = c.wait_wire(lambda line: b"DCC RESUME resume.bin" in line)
        self.assertIn(f"DCC RESUME resume.bin {port} 3".encode(), line)
        listener.settimeout(0.25)
        with self.assertRaises(socket.timeout):
            listener.accept()
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC ACCEPT resume.bin {port} 2\x01\r\n".encode())
        c.barrier("bad-accept")
        with self.assertRaises(socket.timeout):
            listener.accept()
        c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC ACCEPT resume.bin {port} 3\x01\r\n".encode())
        self.send_file(listener, b"new", 3)
        self.assertEqual((c.path / "resume.bin").read_bytes(), b"oldnew")

    def test_resumed_outgoing_send_delivers_suffix_and_finishes(self):
        c = self.client
        c.command("/set DCC_BLOCK_SIZE 16")
        c.barrier("send-resume-settings")
        payload = b"already-sent:remaining-payload"
        offset = len(b"already-sent:")
        for fast, relative in ((False, False), (False, True), (True, False), (True, True)):
            with self.subTest(fast=fast, relative=relative):
                c.command(f"/set DCC_FAST {'ON' if fast else 'OFF'}")
                c.barrier(f"send-resume-fast-{fast}-relative-{relative}")
                name = f"send-resume-{fast}-{relative}.bin"
                (c.path / name).write_bytes(payload)
                c.command(f"/dcc send peer {c.path / name}")
                offer = c.wait_wire(lambda line: b"\x01DCC SEND " in line)
                fields = offer.split(b"\x01DCC SEND ", 1)[1].split(b"\x01", 1)[0].split()
                self.assertEqual(fields[0], name.encode())
                self.assertEqual(int(fields[-1]), len(payload))
                port = int(fields[-2])
                c.send(f":peer!u@h PRIVMSG bxreview :\x01DCC RESUME {name} {port} {offset}\x01\r\n".encode())
                accept = c.wait_wire(lambda line: b"\x01DCC ACCEPT " in line)
                self.assertIn(f"DCC ACCEPT {name} {port} {offset}".encode(), accept)

                with socket.create_connection(("127.0.0.1", port), timeout=3) as peer:
                    peer.settimeout(3)
                    received = bytearray()
                    while len(received) < 16:
                        block = peer.recv(16 - len(received))
                        self.assertTrue(block, "resumed SEND ended before its suffix")
                        received.extend(block)
                    if not fast:
                        final_ack = len(payload) - offset if relative else len(payload)
                        peer.sendall(struct.pack("!I", final_ack))
                        peer.settimeout(0.25)
                        with self.assertRaises(socket.timeout):
                            peer.recv(1)  # an early final-position ACK cannot finish the send
                        peer.settimeout(3)
                    peer.sendall(struct.pack("!I", len(received) + (0 if relative else offset)))
                    while len(received) < len(payload) - offset:
                        block = peer.recv(len(payload) - offset - len(received))
                        self.assertTrue(block, "resumed SEND ended before its suffix")
                        received.extend(block)
                    self.assertEqual(received, payload[offset:])
                    peer.sendall(struct.pack("!I", len(received) + (0 if relative else offset)))
                    try:
                        tail = peer.recv(1)
                    except socket.timeout:
                        self.fail("resumed SEND stalled after final ACK")
                    self.assertEqual(tail, b"", "resumed SEND did not finish after final ACK")
                c.barrier(f"send-resume-complete-{fast}-{relative}")

    def test_changed_resume_file_drops_pending_offer(self):
        c = self.client
        c.command("/set DCC_AUTOGET ON")
        c.command("/set DCC_AUTORENAME OFF")
        c.command("/set DCC_AUTORESUME ON")
        c.barrier("changed-resume-settings")
        path = c.path / "changed.bin"
        path.write_bytes(b"old")
        listener = self.listener()
        port = self.offer("changed.bin", listener, 6)
        c.wait_wire(lambda line: b"DCC RESUME changed.bin" in line)
        path.write_bytes(b"older")
        accept = f":peer!u@h PRIVMSG bxreview :\x01DCC ACCEPT changed.bin {port} 3\x01\r\n".encode()
        c.send(accept)
        c.barrier("changed-resume-rejected")
        self.assertIn(b"file changed or unsafe", c.output)
        c.send(accept)
        c.barrier("changed-resume-duplicate")
        self.assertIn(b"Ignoring unsolicited ACCEPT", c.output)
        listener.settimeout(0.25)
        with self.assertRaises(socket.timeout):
            listener.accept()
        self.assertEqual(path.read_bytes(), b"older")


if __name__ == "__main__":
    unittest.main(verbosity=2)
