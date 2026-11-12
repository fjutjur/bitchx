#!/usr/bin/env python3
"""Dumb mode (-d) leaves on EOF from stdin and sleeps while stdin is idle.

Usage: python3 tests/dumb_eof.py /absolute/path/to/BitchX
"""
import time
import unittest

from compat import cpu_seconds
from network_regression import Client  # consumes the binary path


def snapshot(path):
    return {p.relative_to(path): (p.stat().st_size, p.stat().st_mtime_ns)
            for p in path.rglob("*") if p.is_file()}


class DumbStdinTests(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.addCleanup(self.reap)

    def reap(self):
        # Client.close() asks the client to /quit on stdin; with stdin
        # closed that cannot work, so a client still running is killed.
        c = self.client
        if c.process.poll() is None:
            c.process.kill()
            c.process.wait(timeout=5)
        c.close()

    def check_output(self):
        c = self.client
        c.reader.join(timeout=2)
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def test_eof_on_stdin_quits(self):
        c = self.client
        before = snapshot(c.path)
        c.process.stdin.close()
        end = time.monotonic() + 3
        while c.process.poll() is None and time.monotonic() < end:
            time.sleep(0.05)
        if c.process.poll() is None:
            spent = cpu_seconds(c.process.pid)
            self.fail(f"client still running 3s after EOF on stdin "
                      f"({spent:.2f}s CPU so far)")
        c.reader.join(timeout=2)
        c.server_reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertIn(b"QUIT :BitchX - EOF from stdin", c.received)
        self.assertIn(b"exiting on EOF from stdin", c.output)
        self.assertEqual(snapshot(c.path), before)
        self.check_output()

    def test_idle_stdin_sleeps(self):
        c = self.client
        start = cpu_seconds(c.process.pid)
        time.sleep(2)
        spent = cpu_seconds(c.process.pid) - start
        self.assertLess(spent, 0.2, f"{spent:.2f}s CPU in 2s with idle stdin")
        c.barrier("still-alive")
        c.command("/quit idle done")
        c.process.wait(timeout=5)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.check_output()

    def test_blank_and_split_lines(self):
        # An empty line is ignored; a line written in two parts is run
        # once it is complete, not cut in two.
        # Separate writes: the first part arrives with nothing else buffered.
        c = self.client
        for part in (b"\n", b"/eval echo $toupper(split-"):
            c.process.stdin.write(part)
            c.process.stdin.flush()
            time.sleep(0.3)
        c.command("line)")
        c.barrier("after-split")
        self.assertIsNone(c.process.poll())
        self.assertIn(b"SPLIT-LINE", c.output)
        c.command("/quit split done")
        c.process.wait(timeout=5)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.check_output()


if __name__ == "__main__":
    unittest.main(verbosity=2)
