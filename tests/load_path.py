#!/usr/bin/env python3
"""Check disconnected /LOAD path searches and compressed scripts."""
import bz2
from contextlib import ExitStack
import gzip
import os
from pathlib import Path
import shutil
import subprocess
import sys

binary = str(Path(sys.argv[1]).resolve())


def run(commands, path=None):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("IRC") and k not in ("ENV", "BASH_ENV")}
    env.update(HOME=str(home), TERM="xterm")
    if path is not None:
        env["IRCPATH"] = path
    # Keep the writer open through /quit. Sending EOF here would let a
    # decompressor accidentally reading the client's stdin finish normally.
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as stdin, os.fdopen(writer, "w") as feed:
        feed.write(commands + "/quit\n")
        feed.flush()
        p = subprocess.run([binary, "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                           env=env, cwd=work, stdin=stdin,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    if p.returncode or b"runtime error:" in p.stdout or b"ERROR: AddressSanitizer" in p.stdout:
        raise AssertionError(p.stdout[-3000:])
    return p.stdout


def check(cases, path=None):
    commands = ""
    for name, _ in cases:
        commands += f"/assign bxprobe absent\n/load {name}\n/eval echo result=[$bxprobe]\n"
    try:
        output = run(commands, path)
    except subprocess.TimeoutExpired as exc:
        raise AssertionError(f"/LOAD timed out with stdin open for {cases}") from exc
    actual = [line for line in output.splitlines() if line.startswith(b"result=")]
    expected = [f"result=[{value}]".encode() for _, value in cases]
    if actual != expected:
        raise AssertionError((expected, actual, output[-2000:]))


with ExitStack() as cleanup:
    home = Path(subprocess.check_output(["mktemp", "-d", "/tmp/bx-home.XXXXXX"],
                                        text=True).strip())
    cleanup.callback(shutil.rmtree, home)
    work = home / "work"
    personal = home / ".BitchX"
    scripts = personal / "scripts"
    scripts.mkdir(parents=True)
    work.mkdir()
    local = b"assign bxprobe local\n"
    (work / "bx-local.bx").write_bytes(local)
    (work / "bx-only.bx.gz").write_bytes(gzip.compress(local))
    (work / "bx-choice.bx").write_bytes(local)
    (scripts / "bx-choice.bx").write_bytes(b"assign bxprobe personal\n")
    (personal / "bx-older.bx").write_bytes(b"assign bxprobe older\n")
    (scripts / "bx-older.bx").write_bytes(local)
    check([("bx-local.bx", "absent"), ("bx-only.bx", "absent"),
           ("bx-choice.bx", "personal"), ("bx-older.bx", "older"),
           ("./bx-local.bx", "local"), ("~/work/bx-local.bx", "local")])
    check([("bx-local.bx", "local"), ("bx-choice.bx", "local")], ".")
    print("PASS default LOAD_PATH, explicit paths and IRCPATH")

    if shutil.which("gunzip"):
        check([("./bx-only.bx.gz", "local"), ("./bx-only.bx", "local")])
    if shutil.which("bunzip2"):
        (work / "bx-other.bx.bz2").write_bytes(bz2.compress(local))
        check([("./bx-other.bx.bz2", "local"), ("./bx-other.bx", "local")])

    # Disconnected /LOAD suppresses errors. Check that the next command runs
    # for each missing file. uzfopen_fd.c checks the diagnostic with hooks on.
    for suffix in (".gz", ".bz2", ".z", ".Z"):
        check([("/nonexistent/missing" + suffix, "absent")])
    print("PASS missing compressed scripts leave piped stdin alone")

    if "--tcl" in sys.argv:
        for directory, label in ((work, "local"), (scripts, "personal")):
            (directory / "bx-choice.tcl").write_text(
                f"set f [open result a]\nputs $f {label}\nclose $f\n")
        (work / "bx-local.tcl").write_bytes((work / "bx-choice.tcl").read_bytes())
        commands = "".join(f"/{cmd} {name}.tcl\n"
                           for cmd in ("load", "loadtcl", "tcl -file")
                           for name in ("bx-local", "bx-choice", "./bx-local"))
        output = run(commands)
        if (work / "result").read_text().splitlines() != ["personal", "local"] * 3:
            raise AssertionError(output[-2000:])
        print("PASS /LOAD, /LOADTCL and /TCL -file use the same bare-name search")
