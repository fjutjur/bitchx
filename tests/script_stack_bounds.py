#!/usr/bin/env python3
"""Long script lines and values run in bounded stack and keep their result.

Usage: python3 tests/script_stack_bounds.py /absolute/path/to/BitchX
Command dispatch, line wrapping, file name completion, /DCC SEND and
several string functions used to copy their input to the stack, in some
cases once per line, match or nickname, so a script value larger than the
stack killed the client with SIGSEGV.  Each case runs in a client of its own, in dumb mode, not
connected (-N), with a temporary HOME.  The stack limit is the smaller
of 8 MiB and the hard limit it inherits.  File name completion is reached
through $nickcomp(), which completes DCC file names: $filecomp() asks for
command completion and always returns 0 matches.
"""
from concurrent.futures import ThreadPoolExecutor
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
DOUBLINGS = 20
# $encode() gives two letters for each byte, "abcde" here.
WORD = "".join(chr((b >> 4) + 65) + chr((b & 15) + 65) for b in b"abcde")
BIG = (len(WORD) + 1) << DOUBLINGS      # 11 MB, words of ten letters
LEVELS = 16
FILES = 2700            # 9 MB of paths
WORKERS = 2

# @ s = s ## s doubles a variable without expanding it on a command line.
MAKE_BIG = (["/@ s = [$encode(abcde) ]"] + ["/@ s = s ## s"] * DOUBLINGS)

# Every tag is upper-cased by the client, so the command line itself can
# never be mistaken for the result.
BIG_CASES = {
    # Commands longer than the stack: an alias call from /EVAL, a line
    # parse_line() is given whole, an expression in parentheses and /DEBUG.
    "eval": (["/alias keep @ got = [$*]",
              "/eval keep $s",
              "/eval echo $toupper(tag-eval) $strlen($got)"],
             {b"TAG-EVAL": b"%d" % BIG}),
    "sendline": (["/alias keep @ got = [$*]",
                  "/eval sendline /keep $s",
                  "/eval echo $toupper(tag-sendline) $strlen($got)"],
                 {b"TAG-SENDLINE": b"%d" % BIG}),
    "expression": (["/eval (got = 5) $s",
                    "/eval echo $toupper(tag-expression) $got"],
                   {b"TAG-EXPRESSION": b"5"}),
    "debug": (["/eval debug $s", "/eval echo $toupper(tag-debug) done"],
              {b"TAG-DEBUG": b"done"}),
    # 120 nicknames, each with a copy of a file name of 128 KB.
    "dcc": (["/@ nicks = [n$jot(1 120)]",
             "/@ nicks = sar(g/ /,n/$nicks)",
             "/@ file = repeat(1000 x)",
             *["/@ file = file ## file"] * 7,
             "/eval dcc send $nicks $file",
             "/eval dcc resend $nicks $file",
             "/eval echo $toupper(tag-dcc) $numwords($nicks) $strlen($file)"],
            {b"TAG-DCC": b"1 128000"}),
    "stripc": (["/eval echo $toupper(tag-stripc) $strlen($stripc($s))"],
               {b"TAG-STRIPC": b"%d" % BIG}),
    "nohighlight": (["/eval echo $toupper(tag-nohi) $strlen($nohighlight($s))"],
                    {b"TAG-NOHI": b"%d" % BIG}),
    "beforew": (["/eval echo $toupper(tag-beforew) $strlen($beforew(zz $(s)zz))",
                 "/eval echo $toupper(tag-tow) $strlen($tow(zz $(s)zz))"],
                {b"TAG-BEFOREW": b"%d" % (BIG - 1),
                 b"TAG-TOW": b"%d" % (BIG + 2)}),
    "afterw": (["/eval echo $toupper(tag-afterw) $strlen($afterw(zz zz $s))",
                "/eval echo $toupper(tag-fromw) $strlen($fromw(zz zz $s))"],
               {b"TAG-AFTERW": b"%d" % (BIG - 1),
                b"TAG-FROMW": b"%d" % (BIG + 2)}),
    "deuhc": (["/eval echo $toupper(tag-deuhc) $strlen($deuhc(*!*@$s))"],
              {b"TAG-DEUHC": b"%d" % BIG}),
    "stripcrap": (["/eval echo $toupper(tag-crap) $strlen($stripcrap(ALL $s))"],
                  {b"TAG-CRAP": b"%d" % BIG}),
    "tdiff": (["/eval echo $toupper(tag-tdiff) $strlen($tdiff(1$s))"],
              {b"TAG-TDIFF": b"8"}),
}

# Ordinary use, the same before and after.
SMALL = [
    ("/eval echo $toupper(small-beforew) [$beforew(three one two three o leary)]"
     " [$beforew(x one two)]", b"SMALL-BEFOREW", b"[one two] []"),
    ("/eval echo $toupper(small-tow) [$tow(three one two three o)] [$tow(x one)]",
     b"SMALL-TOW", b"[one two three] []"),
    ("/eval echo $toupper(small-afterw) [$afterw(two one two three o)]"
     " [$afterw(x one)]", b"SMALL-AFTERW", b"[three o] []"),
    ("/eval echo $toupper(small-fromw) [$fromw(two one two three o)]"
     " [$fromw(x one)]", b"SMALL-FROMW", b"[two three o] []"),
    ("/eval echo $toupper(small-deuhc) [$deuhc(*!user@host)] [$deuhc(*!*@*.host)]"
     " [$deuhc(n!u@h)] [$deuhc(none)]", b"SMALL-DEUHC",
     b"[user@host] [*.host] [n!u@h] []"),
    ("/eval echo $toupper(small-tdiff) [$tdiff(3663)] [$tdiff(60)] [$tdiff(0)]"
     " [$tdiff(1.5)]", b"SMALL-TDIFF",
     b"[1 hour 1 minute 3 seconds] [1 minute] [] [1.5 seconds]"),
    ("/eval echo $toupper(small-mask) [$mask(10 n!user@a12b345.example.org)]",
     b"SMALL-MASK", b"[*!*@a*b*.example.org]"),
    ("/eval echo $toupper(small-stripc) [$stripc(a$chr(3)4b$chr(3)c)]"
     " [$strlen($nohighlight(a$chr(2)b))]", b"SMALL-STRIPC", b"[abc] [5]"),
]


def limit_stack():
    """For this process and so for the clients it starts."""
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    soft = STACK if hard == resource.RLIM_INFINITY else min(STACK, hard)
    resource.setrlimit(resource.RLIMIT_STACK, (soft, hard))


def client(home, commands):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("IRC") and key not in ("NAME", "ENV", "BASH_ENV")}
    env.update(HOME=str(home), IRCLIB=str(home), IRCPATH=str(home), TERM="xterm",
               ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    script = "".join(line + "\n" for line in commands + ["/quit done"])
    return subprocess.run([binary, "-d", "-N", "-A", "-q", "-n", "bxreview",
                           "127.0.0.1:1"], cwd=home, env=env,
                          input=script.encode(), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=120)


def make_deep(home):
    """FILES names with a space, each at the end of a path of about 3.3 KB.

    Returns the matches as completion quotes them, or None where the file
    system refuses the names.
    """
    deep = os.path.join(".", "g", *["d" * 200] * LEVELS)
    names = [os.path.join(deep, f"x y {n:04d}") for n in range(FILES)]
    try:
        # One directory at a time, so no path given is longer than allowed.
        fd = os.open(home, os.O_RDONLY)
        try:
            for part in deep.split(os.sep)[1:]:
                os.mkdir(part, dir_fd=fd)
                inner = os.open(part, os.O_RDONLY, dir_fd=fd)
                os.close(fd)
                fd = inner
            for name in names:
                os.close(os.open(os.path.basename(name), os.O_WRONLY | os.O_CREAT,
                                 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    except OSError as exc:
        return None, str(exc)
    return b" ".join(b'"%s"' % os.fsencode(n) for n in names), None


class ScriptStackBounds(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="bitchx-script-")
        root = Path(cls.tmp.name)
        jobs = {name: MAKE_BIG + commands
                for name, (commands, _) in BIG_CASES.items()}
        jobs["numlines"] = ["/eval echo $toupper(tag-numlines) $numlines($jot(1 20000))"]
        jobs["small"] = [command for command, _, _ in SMALL]
        homes = {}
        for name in [*jobs, "filecomp"]:
            homes[name] = root / name
            (homes[name] / ".BitchX").mkdir(parents=True, mode=0o700)
        cls.deep, cls.deep_error = make_deep(homes["filecomp"])
        plain = homes["filecomp"] / "plain"
        plain.mkdir()
        (plain / "a").touch()
        (plain / "b c").touch()
        jobs["filecomp"] = ["/eval echo $toupper(tag-plain) [$nickcomp(./plain/)]"]
        if cls.deep is not None:
            pattern = "./g" + "/*" * LEVELS + "/"
            jobs["filecomp"] += [
                f"/@ got = nickcomp({pattern})",
                "/eval echo $toupper(tag-head) $left(600 $got)",
            ]
        with ThreadPoolExecutor(WORKERS) as pool:
            runs = {name: pool.submit(client, homes[name], commands)
                    for name, commands in jobs.items()}
            cls.runs = {name: run.result() for name, run in runs.items()}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def check(self, name, expected):
        """The client ended well and printed each tag once with its value."""
        run = self.runs[name]
        tail = run.stdout[-2000:].decode(errors="replace")
        self.assertEqual(run.returncode, 0, tail)
        self.assertNotIn(b"ERROR: AddressSanitizer", run.stdout)
        self.assertNotIn(b"runtime error:", run.stdout)
        for tag, value in expected.items():
            found = [line[len(tag) + 1:] for line in run.stdout.split(b"\n")
                     if line.startswith(tag + b" ")]
            self.assertEqual(found, [value], f"{tag!r} in {tail}")

    def test_long_values(self):
        self.assertGreater(BIG, STACK)
        for name, (_, expected) in BIG_CASES.items():
            with self.subTest(name):
                self.check(name, expected)

    def test_numlines(self):
        run = self.runs["numlines"]
        self.assertEqual(run.returncode, 0, run.stdout[-2000:])
        found = [line.split()[1] for line in run.stdout.split(b"\n")
                 if line.startswith(b"TAG-NUMLINES ")]
        self.assertEqual(len(found), 1, run.stdout[-2000:])
        # The count depends on the width a client in dumb mode assumes.
        self.assertGreater(int(found[0]), 500)

    def test_filecomp(self):
        self.check("filecomp", {b"TAG-PLAIN": b'[2 ./plain/a "./plain/b c"]'})
        if self.deep is None:
            self.skipTest(f"cannot make the long paths: {self.deep_error}")
        self.assertGreater(len(self.deep), STACK)
        # $nickcomp() cuts its result to a fixed size, so only the count and
        # the start are compared.
        self.check("filecomp", {b"TAG-HEAD": (b"%d %s" % (FILES, self.deep))[:600]})

    def test_ordinary_use(self):
        self.check("small", {tag: value for _, tag, value in SMALL})


if __name__ == "__main__":
    limit_stack()
    run = unittest.main(verbosity=2, exit=False).result
    if not run.wasSuccessful():
        sys.exit(1)
    if run.skipped:
        for _, reason in run.skipped:
            report("SKIP", reason)
        sys.exit(77)
    print("script stack bounds PASS", flush=True)
