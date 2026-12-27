#!/usr/bin/env python3
"""Native detach is rejected without creating a reconnect endpoint or child."""
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time

from compat import report, require
from network_regression import BINARY, Client

MESSAGE = b'Native detach is unavailable; run BitchX inside tmux or screen.'


def tcp_listeners(pid):
    # Linux procfs only.  Elsewhere the listener comparison below is vacuous;
    # the remaining checks (no child, no files, the refusal text) still run.
    if not Path('/proc/net/tcp').exists():
        return set()
    inodes = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            match = re.fullmatch(r'socket:\[(\d+)\]', os.readlink(fd))
        except OSError:
            continue
        if match:
            inodes.add(match.group(1))
    listeners = set()
    for table in ('/proc/net/tcp', '/proc/net/tcp6'):
        if not Path(table).exists():
            continue
        for line in Path(table).read_text().splitlines()[1:]:
            fields = line.split()
            if fields[3] == '0A' and fields[9] in inodes:
                listeners.add((table, fields[1]))
    return listeners


c = Client()
try:
    pid = c.process.pid
    listeners_before = tcp_listeners(pid)
    c.command('/detach')
    deadline = time.monotonic() + 3
    while MESSAGE not in c.output and time.monotonic() < deadline:
        time.sleep(0.02)
    if MESSAGE not in c.output:
        raise AssertionError(c.output[-1800:])
    c.barrier('detach-rejected')
    start = len(c.output)
    c.command('/set DETACH_ON_HUP ON')
    deadline = time.monotonic() + 3
    while MESSAGE not in c.output[start:] and time.monotonic() < deadline:
        time.sleep(0.02)
    if MESSAGE not in c.output[start:]:
        raise AssertionError(c.output[-1800:])
    c.barrier('detach-on-hup-rejected')
    if b'Value of DETACH_ON_HUP set to OFF' not in c.output[start:]:
        raise AssertionError(c.output[start:])
    start = len(c.output)
    c.command('/set DETACH_ON_HUP')
    c.barrier('detach-on-hup-query')
    query = bytes(c.output[start:]).lower()
    require(b'detach_on_hup' in query and b'off' in query, query)
    start = len(c.output)
    c.command('/detach')
    c.barrier('detach-still-disabled')
    if MESSAGE not in c.output[start:]:
        raise AssertionError(c.output[start:])
    require(c.process.pid == pid and c.process.poll() is None)
    require(not (c.path / '.BitchX' / 'screens').exists())
    require(not (c.path / '.BitchX' / 'pid.bxreview').exists())
    require(tcp_listeners(pid) <= listeners_before)
finally:
    c.close()
    if c.process.returncode != 0:
        raise AssertionError(c.output[-2500:])
    require(b'ERROR: AddressSanitizer' not in c.output)
    require(b'runtime error:' not in c.output)

with tempfile.TemporaryDirectory(prefix='bx-detach-options-') as home:
    env = {key: value for key, value in os.environ.items()
           if not key.startswith('IRC') and key not in ('NAME', 'ENV', 'BASH_ENV')}
    env.update(HOME=home, IRCLIB=home, IRCPATH=home, TERM='xterm')
    for option in ('-B', '-R'):
        process = subprocess.Popen([BINARY, option, '-N', '-A', '-q'],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=env,
                                   start_new_session=True)
        try:
            output, error = process.communicate(timeout=5)
            require(process.returncode != 0, (option, output, error))
            require(MESSAGE in error, (option, output, error))
            require(not (Path(home) / '.BitchX' / 'screens').exists())
        finally:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            if process.poll() is None:
                process.wait(timeout=2)

    result = subprocess.run([BINARY, '-h'], stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, timeout=5)
    listed = [line.split()[0] for line in result.stderr.splitlines()
              if line.startswith(b'   -')]
    require(b'-B' not in listed and b'-R' not in listed, result.stderr)
    require(listed.count(b'-b') == 1, result.stderr)

    script = Path(home) / 'startup.bx'
    script.write_text('echo STARTUP-SCRIPT-LOADED\n')
    for delayed in (False, True):
        command = [BINARY] + (['-b'] if delayed else []) + [
            '-d', '-A', '-N', '-n', 'bxreview', '-l', str(script), '127.0.0.1:1']
        result = subprocess.run(command, input=b'/echo FOREGROUND-READY\n/quit\n',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, timeout=8)
        require(result.returncode == 0, (command, result.stdout, result.stderr))
        require(b'FOREGROUND-READY' in result.stdout, result.stdout)
        require((b'STARTUP-SCRIPT-LOADED' in result.stdout) == (not delayed), result.stdout)
        require(MESSAGE not in result.stdout + result.stderr)

if not Path('/proc/net/tcp').exists():
    report('NOTE', 'no Linux procfs; listening sockets were not compared')
print('detach removal PASS', flush=True)
