#!/usr/bin/env python3
"""Run the test scripts run.sh has listed, several at a time.

Usage: python3 tests/run_jobs.py JOBS SECONDS WORKDIR < list

The list on stdin is NUL-separated: for each test "long", "any" or
"alone", the command and its arguments, and an empty field.  Up to JOBS
tests run at once, those marked "long" started first.  Those marked
"alone" run after all others, one at a time with nothing beside them.
Each test may take SECONDS.

A test's output is kept in a file of its own under WORKDIR and printed
in one piece when the test ends.  Exit status 77 is a skip.  Once a
failure is seen no further test is started; the ones already running are
waited for, and the exit status is 1.  BX_TEST_REPORT names the file that
collects the SKIP and NOTE lines.
"""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from compat import claim_ports, run_with_timeout


def read_jobs(data):
    if not data.endswith(b"\0\0"):
        sys.exit("run_jobs.py: the test list is empty or cut short")
    jobs, fields = [], []
    for field in data.split(b"\0")[:-1]:
        if field:
            fields.append(os.fsdecode(field))
            continue
        if len(fields) < 2 or fields[0] not in ("long", "any", "alone"):
            sys.exit(f"run_jobs.py: bad entry in the test list: {fields}")
        jobs.append((fields[0], fields[1:]))
        fields = []
    return jobs


class Job:
    def __init__(self, number, argv, seconds, work):
        self.name = " ".join(argv)
        self.log = work / f"job-{number}.log"
        self.report = work / f"job-{number}.report"
        self.report.touch()
        self.time = work / f"job-{number}.time"
        ports, self.claim = claim_ports()   # held until the test has ended
        env = dict(os.environ, BX_TEST_REPORT=str(self.report),
                   BX_TEST_PORTS=str(ports))
        # lib.sh compares the two to tell run.sh's sanitizer probe, which
        # is already reported, from a value set by hand.
        if env.get("BX_SAN_REPORTED") == os.environ.get("BX_TEST_REPORT"):
            env["BX_SAN_REPORTED"] = str(self.report)
        self.start = time.monotonic()
        with open(self.log, "wb") as log:
            # A process of its own for each test: run_with_timeout() ends
            # what the test leaves running, also when it is signalled.
            self.process = subprocess.Popen(
                [sys.executable, __file__, "--one", str(self.time), str(seconds), *argv],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, env=env)

    def finish(self):
        """Print the output, pass on SKIP and NOTE lines; True if passed."""
        # Measured by the wrapper: this one may have been held up printing.
        try:
            took = float(self.time.read_text())
        except (OSError, ValueError):
            took = time.monotonic() - self.start
        status = self.process.returncode
        if self.claim:
            self.claim.close()
        if status == 77 and not self.report.stat().st_size:
            self.report.write_text(f"SKIP: {self.name}: exited 77 without a reason\n")
        with open(os.environ["BX_TEST_REPORT"], "ab") as report:
            report.write(self.report.read_bytes())
        print(f"\nRunning {self.name}", flush=True)
        with open(self.log, "rb") as log:
            shutil.copyfileobj(log, sys.stdout.buffer)
        result = {0: "passed", 77: "skipped", 124: "FAILED (timed out)"}.get(
            status, f"FAILED (status {status})")
        print(f"[{result}, {took:.1f} s] {self.name}", flush=True)
        return status in (0, 77)


class Interrupted(Exception):
    pass


def main(limit, seconds, work):
    jobs = read_jobs(sys.stdin.buffer.read())
    running, failed, stopped, started = [], [], [], 0
    printing = False

    def note(signum, _frame):
        # Only noted: a signal must not come between starting a test and
        # listing it as running.  Output nobody reads is given up.
        stopped.append(signum)
        if printing:
            raise Interrupted

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, note)
    try:
        for alone in (False, True):
            kinds = ("alone",) if alone else ("long", "any")
            waiting = [argv for kind in kinds for mark, argv in jobs if mark == kind]
            while running or (waiting and not failed):
                if stopped:
                    return 128 + stopped[0]
                ended = [job for job in running if job.process.poll() is not None]
                for job in ended:
                    running.remove(job)
                    printing = True
                    if stopped:     # noted before printing was set
                        raise Interrupted
                    passed = job.finish()
                    printing = False
                    if not passed:
                        failed.append(job.name)
                if ended:
                    continue    # another may have failed while this was printed
                if waiting and not failed and len(running) < (1 if alone else limit):
                    started += 1
                    running.append(Job(started, waiting.pop(0), seconds, work))
                else:
                    time.sleep(0.02)
    except Interrupted:
        pass
    finally:
        printing = False
        # Interrupted, or the output could not be written.
        for job in running:
            job.process.terminate()
        for job in running:
            job.process.wait()
    if stopped:
        return 128 + stopped[0]
    if failed:
        print(f"\n{len(failed)} test(s) failed, {len(jobs) - started} not started:", file=sys.stderr)
        for name in failed:
            print(f"  {name}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "--one":
        begun = time.monotonic()
        result = run_with_timeout(float(sys.argv[3]), sys.argv[4:])
        Path(sys.argv[2]).write_text(str(time.monotonic() - begun))
        sys.exit(result)
    result = main(int(sys.argv[1]), float(sys.argv[2]), Path(sys.argv[3]))
    if result > 128:
        os._exit(result)    # without waiting to write what is still buffered
    sys.exit(result)
