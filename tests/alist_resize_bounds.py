#!/usr/bin/env python3
"""Adding and removing variables and aliases keeps every one of them.

Usage: python3 tests/alist_resize_bounds.py /absolute/path/to/BitchX
/ASSIGN and /ALIAS keep their entries in sorted arrays that grow and shrink.
Adding and removing a few entries used to shrink an array to one slot or
none.  With none the next entry was written through a null pointer; with one
the array never grew again and later entries were written past its end.  The
client runs in dumb mode, not connected (-N), with a temporary HOME.  After
each step the listing and the expanded values are compared with a dictionary
that had the same changes.
"""
import os
from pathlib import Path
import random
import string
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
LETTERS = string.ascii_lowercase


def check(condition, message):
    # Not assert, which python3 -O leaves out.
    if not condition:
        sys.exit(f"alist resize bounds FAIL: {message}")


class Table:
    """The commands for one array, and what must be in it after each step."""

    def __init__(self, command, prefix):
        self.command, self.prefix = command, prefix
        self.lines, self.expected = [], []
        self.values = {}
        self.serial = 0

    def add(self, *names):
        for name in names:
            self.serial += 1
            value = f"{name}-{self.serial}"
            self.values[name] = value
            body = value if self.command == "assign" else f"echo ran {value}"
            self.lines.append(f"/{self.command} {self.prefix}{name} {body}")

    def remove(self, *names):
        for name in names:
            del self.values[name]
            self.lines.append(f"/{self.command} -{self.prefix}{name}")

    def purge(self, start):
        """/PURGE removes every variable whose name begins with start."""
        self.values = {name: value for name, value in self.values.items()
                       if not name.startswith(start)}
        self.lines.append(f"/purge {self.prefix}{start}")

    def verify(self):
        mark = f"{self.command}-{len(self.expected)}"
        self.lines += [f"/eval echo $toupper(begin-{mark})",
                       f"/{self.command} {self.prefix}",
                       f"/eval echo $toupper(listed-{mark})"]
        names = sorted(self.values)
        listing, result = [], []
        for name in names:
            value = self.values[name]
            if self.command == "assign":
                listing.append([(self.prefix + name).upper(), value])
                self.lines.append(f"/eval echo value [${{{self.prefix}{name}}}]")
                result.append(f"value [{value}]")
            else:
                listing.append([(self.prefix + name).upper(),
                                "echo", "ran", value])
                self.lines.append(f"/{self.prefix}{name}")
                result.append(f"ran {value}")
        self.lines.append(f"/eval echo $toupper(end-{mark})")
        self.expected.append((mark.upper(), listing, result))

    def compare(self, output):
        lines = output.splitlines()
        for mark, listing, result in self.expected:
            for word in ("BEGIN", "LISTED", "END"):
                check(lines.count(f"{word}-{mark}") == 1,
                      f"no {word}-{mark}: {output[-3000:]}")
            begin, listed, end = (lines.index(f"{word}-{mark}")
                                  for word in ("BEGIN", "LISTED", "END"))
            got = [line.split() for line in lines[begin + 1:listed]
                   if line.split()[:1] and
                   line.split()[0].startswith(self.prefix.upper())]
            check(got == listing, f"{mark} lists {got}, not {listing}")
            got = [line for line in lines[listed + 1:end]
                   if line.startswith(("value ", "ran "))]
            check(got == result, f"{mark} gives {got}, not {result}")


def changes(table, shuffle):
    # Shrinks an array that starts empty to one slot, then fills it.
    table.add("a", "b")
    table.remove("a", "b")
    table.add("a")
    table.verify()
    table.add(*LETTERS[1:])
    table.verify()
    table.add(*LETTERS[::3])            # replaces the values
    table.verify()
    table.remove(*reversed(LETTERS))
    table.verify()
    # One entry at a time: each addition found the array empty.
    for name in LETTERS[:8]:
        table.add(name)
        table.remove(name)
    table.add(*reversed(LETTERS))
    table.verify()
    # Names that begin with other names, in and out in any order.
    names = [first + rest for first in "abcd"
             for rest in ("", "a", "ab", "abc", "abcd", "abce", "b", "z")]
    table.remove(*LETTERS)
    for _ in range(3):
        shuffle(names)
        table.add(*names)
        table.verify()
        shuffle(names)
        table.remove(*names[:-3])
        table.verify()
        table.remove(*names[-3:])
    if table.command == "assign":
        table.add(*names)
        table.purge("b")
        table.verify()
        table.purge("cab")
        table.verify()
        table.purge("")
        table.verify()
        table.add(*LETTERS)
        table.verify()


def run(table):
    with tempfile.TemporaryDirectory(prefix="bitchx-alist-") as td:
        home = Path(td)
        (home / ".BitchX").mkdir(mode=0o700)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=td, IRCLIB=td, IRCPATH=td, TERM="xterm",
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        script = "\n".join(table.lines + ["/quit alist done", ""])
        proc = subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                               "127.0.0.1:1"], cwd=home, env=env,
                              input=script.encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=60)
    output = proc.stdout.decode(errors="replace")
    check(proc.returncode == 0,
          f"{table.command}: client exited {proc.returncode}: {output[-3000:]}")
    check("ERROR: AddressSanitizer" not in output, output[-3000:])
    check("runtime error:" not in output, output[-3000:])
    table.compare(output)


for command in ("assign", "alias"):
    # A fixed seed: the same order in every run.
    table = Table(command, "zq")
    changes(table, random.Random(1).shuffle)
    run(table)
print("alist resize bounds PASS", flush=True)
