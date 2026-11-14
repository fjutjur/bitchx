#!/usr/bin/env python3
"""$glob() with many long matches runs in bounded stack and keeps its result.

Usage: python3 tests/glob_stack.py /absolute/path/to/BitchX
$glob() puts each match that holds a space in double quotes.  It used to
build that quoted copy on the stack once per match, and the stack was
only released when the function returned, so many long matches killed
the client with SIGSEGV.  The client runs in dumb mode, not connected
(-N), with a temporary HOME and its stack limited to 8 MiB, so the result
does not depend on the host's limit.
"""
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
STACK = 8 * 1024 * 1024
LEVELS = 16
FILES = 300
REPEAT = 10


def limit_stack():
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    soft = STACK if hard == resource.RLIM_INFINITY else min(STACK, hard)
    resource.setrlimit(resource.RLIMIT_STACK, (soft, hard))


with tempfile.TemporaryDirectory(prefix="bitchx-glob-") as td:
    home = Path(td).resolve()
    (home / ".BitchX").mkdir(mode=0o700)

    # FILES names with a space, each at the end of a path of about 3.3 KB.
    # One pattern matches them all; REPEAT copies of it give about 10 MB
    # of quoted matches, more than the stack holds.
    deep = home / "g"
    for _ in range(LEVELS):
        deep = deep / ("d" * 200)
    deep.mkdir(parents=True)
    names = [f"x y {n:04d}" for n in range(FILES)]
    for name in names:
        (deep / name).touch()
    pattern = "~/g" + "/*" * (LEVELS + 1)
    one = " ".join(f'"{deep / name}"' for name in names)
    big = " ".join([one] * REPEAT)
    assert len(big) > STACK

    # Ordinary use: plain and spaced names, directories marked with a
    # slash, several patterns, a quoted pattern, a pattern with no match.
    plain = home / "plain"
    plain.mkdir()
    (plain / "a").touch()
    (plain / "b c").touch()
    (plain / "dir").mkdir()
    (plain / "d e").mkdir()
    p = str(plain)
    small = f'{p}/a "{p}/b c" "{p}/d e/" {p}/dir/'

    env = {key: value for key, value in os.environ.items()
           if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
    env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home), TERM="xterm",
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    # The token before each result is upper-cased by the client, so the
    # command line itself can never be mistaken for the result.
    patterns = " ".join([pattern] * REPEAT)
    commands = [
        f"/eval echo $toupper(glob-big) $strlen($glob({patterns}))",
        f"/eval echo $toupper(glob-head) $left(600 $glob({patterns}))",
        f"/eval echo $toupper(glob-tail) $right(600 $glob({patterns}))",
        "/eval echo $toupper(glob-small) [$glob(~/plain/*)]",
        "/eval echo $toupper(glob-two) [$glob(~/plain/a ~/plain/b*)]",
        '/eval echo $toupper(glob-quoted) [$glob("~/plain/b c")]',
        "/eval echo $toupper(glob-none) [$glob(~/plain/zzz*)] [$glob()]",
        "/quit glob done",
    ]
    script = "".join(line + "\n" for line in commands)
    proc = subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                           "127.0.0.1:1"], cwd=home, env=env,
                          input=script.encode(), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, preexec_fn=limit_stack,
                          timeout=120)
    output = proc.stdout
    tail = output[-3000:].decode(errors="replace")
    assert proc.returncode == 0, f"client exited {proc.returncode}: {tail}"
    assert b"ERROR: AddressSanitizer" not in output, tail
    assert b"runtime error:" not in output, tail
    lines = output.split(b"\n")

    def result(tag):
        found = [line for line in lines if line.startswith(tag + b" ")]
        assert len(found) == 1, f"{tag!r}: {found!r} in {tail}"
        return found[0][len(tag) + 1:].decode()

    assert result(b"GLOB-BIG") == str(len(big)), tail
    assert result(b"GLOB-HEAD") == big[:600], tail
    assert result(b"GLOB-TAIL") == big[-600:], tail
    assert result(b"GLOB-SMALL") == f"[{small}]", tail
    assert result(b"GLOB-TWO") == f'[{p}/a "{p}/b c"]', tail
    assert result(b"GLOB-QUOTED") == f'["{p}/b c"]', tail
    assert result(b"GLOB-NONE") == "[] []", tail
print("glob stack PASS", flush=True)
