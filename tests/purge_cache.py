#!/usr/bin/env python3
"""/PURGE works before and after the first variable lookup.

Usage: python3 tests/purge_cache.py /absolute/path/to/BitchX
The cache of recently used variables is allocated by the first lookup.
/PURGE used to go through its slots without checking for that, and read
from a null pointer when no variable had been looked up yet.
The client runs in dumb mode, not connected (-N), with a temporary HOME,
so nothing but the commands below can look up a variable.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
CACHED = [f"zqb{letter}" for letter in "abcdefghijkl"]  # more than its 10 slots


def check(condition, message):
    # Not assert, which python3 -O leaves out.
    if not condition:
        sys.exit(f"purge cache FAIL: {message}")


def show(names):
    return "".join(f"[${name}]" for name in names)


# Up to the first $ no variable is looked up, so the cache is not there.
EMPTY = [
    "/assign zqaone 1",
    "/assign zqatwo 2",
    "/assign zqkeep kept",
    "/purge zqnone",
    "/purge zqa",
    "/echo purged before lookup",
]
# The variables are looked up, purged while in the cache, looked up again
# and set again: a slot left behind would give the old, freed entry.
FILLED = [
    f"/eval echo first {show(['zqaone', 'zqatwo', 'zqkeep'])}",
    *(f"/assign {name} {name}-old" for name in CACHED),
    f"/eval echo cached {show(CACHED)}",
    "/purge zqb",
    f"/eval echo purged {show(CACHED + ['zqkeep'])}",
    *(f"/assign {name} {name}-new" for name in CACHED),
    f"/eval echo again {show(CACHED + ['zqkeep'])}",
]
EXPECTED = [
    "purged before lookup",
    "first [][][kept]",
    "cached " + "".join(f"[{name}-old]" for name in CACHED),
    "purged " + "[]" * len(CACHED) + "[kept]",
    "again " + "".join(f"[{name}-new]" for name in CACHED) + "[kept]",
]


def run(commands):
    with tempfile.TemporaryDirectory(prefix="bitchx-purge-") as td:
        (Path(td) / ".BitchX").mkdir(mode=0o700)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")
               # An unset variable is looked up in the environment as well.
               and not key.lower().startswith("zq")}
        # IRCHOST: without IPv6 the client resolves its host name at startup.
        env.update(HOME=td, IRCLIB=td, IRCPATH=td, IRCHOST="127.0.0.1", TERM="xterm",
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        script = "\n".join(commands + ["/quit purge done", ""])
        # -b puts off the startup scripts until a server is connected, which -N
        # prevents.  -q leaves out only the user's own, not the installed bxglobal.
        proc = subprocess.run([binary, "-d", "-N", "-A", "-b", "-q", "-n", "bxreview",
                               "127.0.0.1:1"], cwd=td, env=env,
                              input=script.encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=60)
    output = proc.stdout.decode(errors="replace")
    check(proc.returncode == 0, f"client exited {proc.returncode}: {output[-3000:]}")
    check("ERROR: AddressSanitizer" not in output, output[-3000:])
    check("runtime error:" not in output, output[-3000:])
    return output.splitlines()


lines = run(EMPTY + FILLED)
for line in EXPECTED:
    check(lines.count(line) == 1, f"no line {line!r} in {lines[-40:]}")
print("purge cache PASS", flush=True)
