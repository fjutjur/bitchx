#!/usr/bin/env python3
"""A WINDOW hook on the failed-write message may wait for the process.

/EXEC -INQUIET to a child that closed its stdin prints a diagnostic.  A
WINDOW hook on that line runs /WAIT %proc, whose nested event loop reaps and
frees the process before the hook returns.  The client must not touch the
process record afterwards.  Meaningful with an AddressSanitizer client; with
a plain build it still checks the diagnostic and a clean exit.

Usage: python3 tests/exec_write_hook.py /absolute/path/to/BitchX
"""
import time

from network_regression import Client  # consumes binary path


def wait_output(c, needle, timeout=8):
    end = time.monotonic() + timeout
    while needle not in c.output:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, (needle, c.output[-1500:].decode(errors="replace"))
        time.sleep(0.02)


c = Client()
try:
    # The child closes stdin at once and exits shortly after, so the write
    # fails with EPIPE and the hook's /WAIT returns once it is reaped.
    c.command('/exec -name deaf sh -c "exec 0<&-; sleep 1"')
    time.sleep(0.3)
    c.barrier('started')
    c.command('/on ^window "*Unable to write to process*" '
              '{wait %deaf;echo HOOK-WAITED $0}')
    c.command('/exec -inquiet %deaf lost-text')
    wait_output(c, b'HOOK-WAITED')
    c.barrier('after-hook')
    # The same with the echoing form, whose own output can run hooks too.
    c.command('/exec -name deaf sh -c "exec 0<&-; sleep 1"')
    time.sleep(0.3)
    c.barrier('restarted')
    start = len(c.output)
    c.command('/exec -in %deaf lost-text')
    end = time.monotonic() + 8
    while b'HOOK-WAITED' not in c.output[start:]:
        assert c.process.poll() is None, c.output[-2500:]
        assert time.monotonic() < end, c.output[start:]
        time.sleep(0.02)
    c.barrier('after-second-hook')
    print('exec write hook PASS', flush=True)
finally:
    c.close()
    assert b'ERROR: AddressSanitizer' not in c.output, c.output[-4000:]
    assert b'runtime error:' not in c.output
    assert c.process.returncode == 0, c.output[-2500:]
