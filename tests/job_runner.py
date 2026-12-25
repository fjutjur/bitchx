#!/usr/bin/env python3
"""run_jobs.py with stand-in tests: order, failures, skips, and nothing
left running after a crash, a timeout, a signal or a closed output.

Usage: python3 tests/job_runner.py
Starts no client and makes no connection.
"""
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest

from compat import claim_ports, counts_waiting, cpu_seconds, report

RUNNER = str(Path(__file__).with_name("run_jobs.py"))
LINUX = sys.platform.startswith("linux")
# Starts a sleeper, in a session of its own on Linux, and notes its pid.
SLEEPER = ("import subprocess, sys; p = subprocess.Popen(['sleep', '60'], "
           f"start_new_session={LINUX}); open(sys.argv[1], 'w').write(str(p.pid) + ' '); ")


def entry(mark, *argv):
    return b"".join(os.fsencode(a) + b"\0" for a in (mark, *argv)) + b"\0"


def shell(mark, text):
    return entry(mark, "sh", "-c", text)


class Runner(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="bitchx-jobs-")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.report = self.work / "report"
        self.report.touch()

    def start(self, listed, limit=2, seconds=20, **kwargs):
        (self.work / "list").write_bytes(listed)
        with open(self.work / "list", "rb") as stdin:
            return subprocess.Popen(
                [sys.executable, RUNNER, str(limit), str(seconds), str(self.work)], stdin=stdin,
                env=dict(os.environ, BX_TEST_REPORT=str(self.report)),
                **{"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, **kwargs})

    def run_list(self, listed, **kwargs):
        process = self.start(listed, **kwargs)
        output = process.communicate(timeout=60)[0].decode()
        return process.returncode, output

    def sleeper(self, then):
        return entry("any", sys.executable, "-c", SLEEPER + then, str(self.work / "pid"))

    def sleeper_pid(self):
        end = time.monotonic() + 20
        while time.monotonic() < end:
            try:
                text = (self.work / "pid").read_text()
            except OSError:
                text = ""
            if text.endswith(" "):
                return int(text)
            time.sleep(0.02)
        raise AssertionError("the stand-in test did not start")

    def assert_gone(self, pid):
        # The runner has ended; init may still have to collect the process.
        end = time.monotonic() + 5
        while time.monotonic() < end:
            try:
                os.kill(pid, 0)
                if LINUX and Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()[0] == b"Z":
                    return
            except (ProcessLookupError, FileNotFoundError):
                return
            time.sleep(0.05)
        os.kill(pid, signal.SIGKILL)
        self.fail("a process of the test was left running")

    def test_order_and_skips(self):
        status, output = self.run_list(
            shell("alone", "echo last") + shell("any", "exit 77") +
            shell("any", 'echo "SKIP: x: why" >> "$BX_TEST_REPORT"; exit 77') +
            entry("long", "echo", "two  words"), limit=1)
        self.assertEqual(status, 0, output)
        self.assertLess(output.index("\ntwo  words\n"), output.index("exit 77"))
        self.assertGreater(output.index("\nlast\n"), output.rindex("[skipped"))
        lines = self.report.read_text().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("without a reason", lines[0])
        self.assertEqual(lines[1], "SKIP: x: why")

    def test_failure_stops_the_run(self):
        begun = str(self.work / "begun")
        status, output = self.run_list(
            # The first fails only once the second has started.
            entry("any", "sh", "-c", 'until [ -e "$0" ]; do sleep 0.05; done; exit 3', begun) +
            entry("any", "sh", "-c", ': > "$0"; sleep 1; echo finished; exit 77', begun) +
            shell("any", "echo never") + shell("alone", "echo never"))
        self.assertEqual(status, 1, output)
        self.assertIn("\nfinished\n", output)
        self.assertNotIn("\nnever\n", output)
        self.assertIn("1 test(s) failed, 2 not started", output)
        self.assertEqual(len(self.report.read_text().splitlines()), 1)

    def test_bad_lists(self):
        whole = shell("any", "echo ran")
        for listed in (b"", whole[:-1], whole + b"any\0echo\0", whole + b"any\0ec", entry("some", "echo")):
            with self.subTest(listed=listed):
                status, output = self.run_list(listed)
                self.assertNotEqual(status, 0)
                self.assertNotIn("\nran\n", output)

    def test_crash_leaves_nothing(self):
        status, output = self.run_list(self.sleeper("import os; os.kill(os.getpid(), 9)"))
        self.assertEqual(status, 1, output)
        self.assertIn("FAILED (status 137)", output)
        self.assert_gone(self.sleeper_pid())

    def test_timeout_leaves_nothing(self):
        status, output = self.run_list(self.sleeper("p.wait()"), seconds=1)
        self.assertEqual(status, 1, output)
        self.assertIn("timed out", output)
        self.assert_gone(self.sleeper_pid())

    def test_signal_leaves_nothing(self):
        process = self.start(self.sleeper("p.wait()"))
        pid = self.sleeper_pid()
        process.terminate()
        process.communicate(timeout=20)
        self.assertEqual(process.returncode, 128 + signal.SIGTERM)
        self.assert_gone(pid)

    def test_closed_output_leaves_nothing(self):
        process = self.start(self.sleeper("p.wait()") + shell("any", "sleep 1; echo text"),
                             stderr=subprocess.DEVNULL)
        process.stdout.close()
        pid = self.sleeper_pid()
        self.assertNotEqual(process.wait(timeout=20), 0)
        self.assert_gone(pid)

    def test_signal_with_output_nobody_reads(self):
        # More than a pipe holds, while another test is still running.
        process = self.start(self.sleeper("p.wait()") +
                             shell("any", 'i=0; while [ $i -lt 20000 ]; do echo "line $i"; i=$((i+1)); done'))
        pid = self.sleeper_pid()
        time.sleep(2)
        process.terminate()
        self.assertEqual(process.wait(timeout=20), 128 + signal.SIGTERM)
        process.stdout.close()
        self.assert_gone(pid)

    def test_port_sets_differ(self):
        # Two runners at once; every stand-in waits until all have started.
        number, claim = claim_ports()
        if claim is None:
            report("SKIP", "sets of test ports: this user can bind none")
            self.skipTest("no ports to claim")
        claim.close()
        begun = self.work / "begun"
        begun.mkdir()
        text = ('echo "set $BX_TEST_PORTS"; : > "$0/$$"; '
                'while [ "$(ls "$0" | wc -l)" -lt 6 ]; do sleep 0.05; done')
        runners = []
        for name in ("a", "b"):
            (self.work / name).mkdir()
            (self.work / name / "report").touch()
            (self.work / name / "list").write_bytes(
                entry("any", "sh", "-c", text, str(begun)) * 3)
            with open(self.work / name / "list", "rb") as listed:
                runners.append(subprocess.Popen(
                    [sys.executable, RUNNER, "3", "60", str(self.work / name)], stdin=listed,
                    env=dict(os.environ, BX_TEST_REPORT=str(self.work / name / "report")),
                    stdout=subprocess.PIPE))
        output = b"".join(runner.communicate(timeout=90)[0] for runner in runners)
        self.assertEqual([runner.returncode for runner in runners], [0, 0], output)
        sets = re.findall(rb"^set ([0-9]+)", output, re.M)
        self.assertEqual(len(sets), 6, output)
        self.assertEqual(len(set(sets)), 6, sets)

    def test_time_does_not_include_printing(self):
        # Both end at once; nobody reads the first one's output for a while.
        text = 'i=0; while [ $i -lt 20000 ]; do echo "line $i"; i=$((i+1)); done'
        process = self.start(shell("any", text) + shell("any", text))
        time.sleep(4)
        output = process.communicate(timeout=60)[0].decode()
        self.assertEqual(process.returncode, 0)
        times = re.findall(r"^\[passed, ([0-9.]+) s\]", output, re.M)
        self.assertEqual(len(times), 2)
        self.assertLess(max(map(float, times)), 3)

    def test_busy_loop_shows_on_a_busy_machine(self):
        if not counts_waiting():
            report("SKIP", "busy loop on a busy machine: no time spent waiting for a processor is recorded here")
            self.skipTest("no scheduler statistics")
        # Five loops on one processor: each gets a fifth of it.
        cpu = min(os.sched_getaffinity(0))
        loops = []
        try:
            for _ in range(5):
                loops.append(subprocess.Popen(
                    [sys.executable, "-c", f"import os\nos.sched_setaffinity(0, [{cpu}])\nwhile True: pass"]))
            time.sleep(0.5)
            before = cpu_seconds(loops[0].pid)
            time.sleep(1)
            self.assertGreater(cpu_seconds(loops[0].pid) - before, 0.5)
        finally:
            for loop in loops:
                loop.kill()
                loop.wait()


if __name__ == "__main__":
    unittest.main(verbosity=2)
