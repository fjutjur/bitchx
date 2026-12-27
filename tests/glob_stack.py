#!/usr/bin/env python3
"""$glob() with many long matches runs in bounded stack and keeps its result.

Usage: python3 tests/glob_stack.py /absolute/path/to/BitchX
$glob() puts each match that holds a space in double quotes.  It used to
build that quoted copy on the stack once per match, and the stack was
only released when the function returned, so many long matches killed
the client with SIGSEGV.  The client runs in dumb mode, not connected
(-N), with a temporary HOME.  Its stack limit is the smaller of 8 MiB
and the hard limit it inherits.  The files are made in a directory of
the test's own and the patterns are relative to it, so the results do
not depend on the name of the temporary directory.  Where the file
system cannot hold the long paths of the large case, that case is
skipped (status 77) and the rest still runs.
"""
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import unittest

from compat import report

binary = str(Path(sys.argv.pop(1)).resolve())
STACK = 8 * 1024 * 1024
LEVELS = 16
FILES = 300
REPEAT = 10


def limit_stack():
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    soft = STACK if hard == resource.RLIM_INFINITY else min(STACK, hard)
    resource.setrlimit(resource.RLIMIT_STACK, (soft, hard))


def quoted(names):
    """What $glob() returns for these matches, in this order."""
    return b" ".join(b'"%s"' % n if b" " in n else n for n in names)


def make_deep(work):
    """FILES names with a space, each at the end of a path of about 3.3 KB.

    One pattern matches them all; REPEAT copies of it give about 10 MB
    of quoted matches, more than the stack holds.  Returns the expected
    result, or None where the file system refuses the names.
    """
    deep = os.path.join("g", *["d" * 200] * LEVELS)
    names = [os.path.join(deep, f"x y {n:04d}") for n in range(FILES)]
    try:
        # Relative to work, so the length of its own name does not count.
        fd = os.open(work, os.O_RDONLY)
        try:
            path = ""
            for part in deep.split(os.sep):
                path = os.path.join(path, part)
                os.mkdir(path, dir_fd=fd)
            for name in names:
                os.close(os.open(name, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    except OSError as exc:
        return None, str(exc)
    one = quoted([os.fsencode(n) for n in names])
    return b" ".join([one] * REPEAT), None


class GlobStack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="bitchx-glob-")
        home = Path(cls.tmp.name)
        (home / ".BitchX").mkdir(mode=0o700)
        work = home / "work"
        work.mkdir()
        cls.big, cls.big_error = make_deep(work)

        # Ordinary use: plain and spaced names, directories marked with
        # a slash.
        plain = work / "plain"
        plain.mkdir()
        (plain / "a").touch()
        (plain / "b c").touch()
        (plain / "dir").mkdir()
        (plain / "d e").mkdir()
        (work / "one.a").touch()
        (work / "two words.a").touch()

        env = {key: value for key, value in os.environ.items()
               if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
        env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home), TERM="xterm",
                   ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        # The token before each result is upper-cased by the client, so
        # the command line itself can never be mistaken for the result.
        commands = []
        if cls.big is not None:
            patterns = " ".join(["g" + "/*" * (LEVELS + 1)] * REPEAT)
            commands += [
                f"/eval echo $toupper(glob-big) $strlen($glob({patterns}))",
                f"/eval echo $toupper(glob-head) $left(600 $glob({patterns}))",
                f"/eval echo $toupper(glob-tail) $right(600 $glob({patterns}))",
            ]
        commands += [
            "/eval echo $toupper(glob-small) [$glob(plain/*)]",
            "/eval echo $toupper(glob-two) [$glob(plain/a plain/b*)]",
            '/eval echo $toupper(glob-quoted) [$glob("plain/b c")]',
            "/eval echo $toupper(glob-none) [$glob(plain/zzz*)]",
            "/eval echo $toupper(glob-spaces) [$glob(*.a  )]",
            '/eval echo $toupper(glob-empty-last) [$glob(*.a "")]',
            '/eval echo $toupper(glob-empty) [$glob()] [$glob("")]',
            "/quit glob done",
        ]
        script = "".join(line + "\n" for line in commands)
        cls.proc = subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                                   "127.0.0.1:1"], cwd=work, env=env,
                                  input=script.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, preexec_fn=limit_stack,
                                  timeout=120)
        cls.output = cls.proc.stdout
        cls.lines = cls.output.split(b"\n")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def tail(self):
        return self.output[-3000:].decode(errors="replace")

    def result(self, tag):
        found = [line for line in self.lines if line.startswith(tag + b" ")]
        self.assertEqual(len(found), 1, f"{tag!r}: {found!r} in {self.tail()}")
        return found[0][len(tag) + 1:]

    def test_client_exits_cleanly(self):
        self.assertEqual(self.proc.returncode, 0, self.tail())
        self.assertNotIn(b"ERROR: AddressSanitizer", self.output)
        self.assertNotIn(b"runtime error:", self.output)

    def test_many_long_matches(self):
        if self.big is None:
            self.skipTest(f"cannot make the long paths: {self.big_error}")
        self.assertGreater(len(self.big), STACK)
        self.assertEqual(self.result(b"GLOB-BIG"), b"%d" % len(self.big))
        self.assertEqual(self.result(b"GLOB-HEAD"), self.big[:600])
        self.assertEqual(self.result(b"GLOB-TAIL"), self.big[-600:])

    def test_ordinary_use(self):
        self.assertEqual(self.result(b"GLOB-SMALL"),
                         b'[plain/a "plain/b c" "plain/d e/" plain/dir/]')
        self.assertEqual(self.result(b"GLOB-TWO"), b'[plain/a "plain/b c"]')
        self.assertEqual(self.result(b"GLOB-QUOTED"), b'["plain/b c"]')
        self.assertEqual(self.result(b"GLOB-NONE"), b"[]")

    def test_trailing_spaces_preserve_matches(self):
        self.assertEqual(self.result(b"GLOB-SPACES"), b'[one.a "two words.a"]')

    def test_empty_quoted_pattern_preserves_matches(self):
        self.assertEqual(self.result(b"GLOB-EMPTY-LAST"), b'[one.a "two words.a"]')

    def test_empty_patterns(self):
        self.assertEqual(self.result(b"GLOB-EMPTY"), b"[] []")


if __name__ == "__main__":
    run = unittest.main(verbosity=2, exit=False).result
    if not run.wasSuccessful():
        sys.exit(1)
    if run.skipped:
        for _, reason in run.skipped:
            report("SKIP", reason)
        sys.exit(77)
    print("glob stack PASS", flush=True)
