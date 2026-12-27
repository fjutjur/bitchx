#!/usr/bin/env python3
"""A WINDOW hook on the failed-write message may wait for the process.

/EXEC -INQUIET to a child whose stdin is already closed prints a diagnostic.
A WINDOW hook on that line runs /WAIT %proc, whose nested event loop reaps
and frees the process before the hook returns.  The client must not touch
the process record afterwards.  Meaningful with an AddressSanitizer client;
with a plain build it still checks the diagnostic and a clean exit.

The child is a tiny program this test compiles and starts with /EXEC
-DIRECT.  It closes its own stdin.  The result does not depend on which
shell /bin/sh is, or on what that shell does with a closed descriptor.

The /ON confirmation line repeats the hook pattern, so a WINDOW hook
matches it.  The hook is installed before any process exists, and the
assertions look only at output from after the write.  That output has to
be the client's diagnostic ("Unable to write to process N: ..."), not the
confirmation ("On WINDOW from").

Usage: python3 tests/exec_write_hook.py /absolute/path/to/BitchX
"""
import os
import shutil
import subprocess
import tempfile
import time

from compat import require
from network_regression import Client  # consumes binary path


def compile_closer():
    """A program that closes stdin and stays alive long enough to /WAIT."""
    work = tempfile.mkdtemp(prefix="bx-exec-hook-")
    src = os.path.join(work, "close-stdin.c")
    exe = os.path.join(work, "close-stdin")
    with open(src, "w", encoding="ascii") as handle:
        handle.write("#include <unistd.h>\n"
                     "int main(void){close(0);write(1,\"CHILD-READY\\n\",12);sleep(3);return 0;}\n")
    cc = os.environ.get("CC", "cc").split()
    subprocess.check_call(cc + ["-O1", "-o", exe, src])
    return work, exe


def wait_since(c, start, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output[start:]:
        if c.process.poll() is not None:
            raise AssertionError(c.output[-2500:])
        if time.monotonic() >= end:
            raise AssertionError(c.output[start:])
        time.sleep(0.02)


def assert_real_diagnostic(chunk, echoed):
    # The confirmation is "On WINDOW from ...".  The diagnostic is
    # "Unable to write to process N: <errno>".
    require(b"HOOK-SAW" in chunk, chunk)
    require(b"Unable to write to process" in chunk, chunk)
    require(b"On WINDOW from" not in chunk, chunk)
    require(b":" in chunk, chunk)
    if echoed:
        require(b"lost-text" in chunk, chunk)
    else:
        require(b"lost-text" not in chunk, chunk)


work, exe = compile_closer()
c = Client()
try:
    # Before any %deaf exists, so the confirmation match cannot /WAIT a
    # live process and look like the write failed.
    c.command('/on ^window "*Unable to write to process*" '
              '{wait %deaf;echo HOOK-SAW $0-}')
    c.barrier("hook-set")

    def failed_write(tag, how, echoed):
        # A client barrier alone cannot tell us when the child closed stdin.
        start = len(c.output)
        c.command("/exec -direct -name deaf %s" % exe)
        wait_since(c, start, b"CHILD-READY")
        c.barrier(tag + "-up")
        start = len(c.output)
        c.command(how)
        wait_since(c, start, b"HOOK-SAW")
        c.barrier(tag + "-after")
        assert_real_diagnostic(bytes(c.output[start:]), echoed)

    failed_write("quiet", "/exec -inquiet %deaf lost-text", False)
    # The echoing form's own output can run hooks too.
    failed_write("echo", "/exec -in %deaf lost-text", True)
    print("exec write hook PASS", flush=True)
finally:
    c.close()
    shutil.rmtree(work, ignore_errors=True)
    if b"ERROR: AddressSanitizer" in c.output:
        raise AssertionError(c.output[-4000:])
    require(b"runtime error:" not in c.output)
    if c.process.returncode != 0:
        raise AssertionError(c.output[-2500:])
