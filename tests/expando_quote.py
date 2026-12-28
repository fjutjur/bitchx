#!/usr/bin/env python3
"""$^c quotes the listed characters in the value of an expansion.

Usage: python3 tests/expando_quote.py /absolute/path/to/BitchX
Loopback server only.  $^c puts a backslash before every c in the value
($$ for a $), and before nothing else.  The expander called the quoting
function through the module table at the index DOUBLE_QUOTE, which
alias.c had defined as the character '"': the call went to another
function, which did not quote and read outside the value.

Quoting protects only the characters listed.  A backslash already in the
value is not one of them unless \\ is listed too: with $^; alone, a value
holding \\; becomes \\\\; and, parsed once more, the first backslash
escapes the second and the ; separates commands.  Text from the network
stays text on a second parse only if the set holds \\ as well as the
characters that matter there, as in $^\\^;.  The cases below pin both.

The short cases check the exact text the client shows, with and without a
$[N] width.  Values of several MB, with the stack limited to 8 MiB, are
checked by their length and by bytes at both ends and in the middle.
$^c($name) quoted its value twice, once inside the parentheses and once
outside; each form that expands a value inside another is checked to
quote it once.  $^c@name and $^c#name count the characters or words of
the quoted value; $^c(@name) counts the value as it is.

The last test preprocesses the client sources as the configured build
compiles them and checks that every call through the module table uses
an index name, not a macro that replaced it.
"""
import os
from pathlib import Path
import re
import resource
import shlex
import subprocess
import tempfile
import unittest

from compat import report
import network_regression
from network_regression import Client  # consumes the binary path

STACK = 8 << 20
BIG = 4500000
WIDE = 5000000
# The quoted text does not fit the stack.
if not (2 * BIG > STACK and 2 * WIDE > STACK):
    raise AssertionError


def limit_stack():
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    if soft == resource.RLIM_INFINITY or soft > STACK:
        resource.setrlimit(resource.RLIMIT_STACK, (STACK, hard))


class StackClient(Client):
    """The fixture's client, with a stack of at most STACK bytes."""
    def __init__(self):
        real = subprocess.Popen

        def popen(args, **kwargs):
            kwargs["preexec_fn"] = limit_stack
            return real(args, **kwargs)

        network_regression.subprocess.Popen = popen
        try:
            super().__init__()
        finally:
            network_regression.subprocess.Popen = real


# Typed commands are not expanded, so these values are taken as written.
VALUES = (
    '/assign d say "hi" now',
    r'/assign b a\b',
    '/assign s cost $5; rm',
    '/assign c {x} [y] (z)',
    '/assign k a^b',
    '/assign v a;echo QUOTE-INJECTED',
    '/assign ref v',
    '/assign ref2 ref',
    '/assign refb b',
    # A backslash of its own before the ;.
    r'/assign u a\;echo QUOTE-SECOND',
    '/assign refu u',
    '/assign p a$Nb',
    '/assign w 10',
    '/@ e = chr(97 233 34 255)',
)


class ExpandoQuote(unittest.TestCase):
    def setUp(self):
        self.client = StackClient()
        self.addCleanup(self.client.close)
        self.step = 0
        self.run_commands(*VALUES)

    def tearDown(self):
        c = self.client
        if c.process.poll() is None:
            c.command("/quit regression complete")
        c.process.wait(timeout=5)
        c.reader.join(timeout=2)
        self.assertEqual(c.process.returncode, 0, c.output[-3000:])
        self.assertNotIn(b"runtime error:", c.output)
        self.assertNotIn(b"ERROR: AddressSanitizer", c.output)

    def run_commands(self, *commands):
        c = self.client
        start = len(c.output)
        for command in commands:
            c.process.stdin.write(command.encode("latin-1") + b"\n")
            c.process.stdin.flush()
        self.step += 1
        c.barrier(f"quote-{self.step}")
        # Every line shown, the first one too, starts after a newline.
        return b"\n" + bytes(c.output[start:])

    def check(self, cases):
        """Echo each expansion between <> and compare the line exactly."""
        commands = [f"/eval echo {tag}<{text}>" for tag, text, _ in cases]
        output = self.run_commands(*commands)
        for tag, text, shown in cases:
            with self.subTest(tag=tag, text=text):
                self.assertIn(b"\n%s<%s>\n" % (tag.encode(), shown), output)

    def test_quote_sets(self):
        self.check((
            ("Q1", '$^"d', rb'say \"hi\" now'),
            ("Q2", r"$^\b", rb"a\\b"),
            ("Q3", "$^$s", rb"cost $$5; rm"),
            ("Q4", "$^;s", rb"cost $5\; rm"),
            ("Q5", "$^{^}c", rb"\{x\} [y] (z)"),
            ("Q6", "$^[^]^(^)c", rb"{x} \[y\] \(z\)"),
            ("Q7", r'$^"^\^$^;d', rb'say \"hi\" now'),
            ("Q8", r'$^"^\^$^;b', rb"a\\b"),
            ("Q9", r'$^"^\^$^;s', rb"cost $$5\; rm"),
            ("Q10", "$^ d", rb'say\ "hi"\ now'),
            ("Q11", "$^^k", rb"a\^b"),
            # Nothing to quote: the value as it is.
            ("Q12", "$^^d", rb'say "hi" now'),
            ("Q13", "$^dd", rb'say "hi" now'),
            ("Q14", "$^;d", rb'say "hi" now'),
        ))

    def test_other_expandos(self):
        self.check((
            ("O1", '$^"$$', rb"$"),
            ("O2", "$^$$$", rb"$$"),
            ("O3", '$^"{d}', rb'say \"hi\" now'),
            ("O4", '$^"left(5 $d)', rb'say \"'),
            ("O5", '$^"nosuchvar', rb""),
            ("O6", '$^"d$^;s', rb'say \"hi\" nowcost $5\; rm'),
            ("O7", "$d$s", rb'say "hi" nowcost $5; rm'),
        ))
        output = self.run_commands(
            '/alias qa echo O8<$^"*><$^"1><$^"[4]0><$^;2->',
            '/qa "x" y"z w;v')
        self.assertIn(rb'''O8<\"x\" y\"z w;v><y\"z><\"x\" ><w\;v>''' + b"\n",
                      output)

    def test_widths(self):
        # The width applies first, then the quoting.  Pad characters are
        # quoted like the rest.
        self.check((
            ("W1", '$^"[8]d', rb'say \"hi\"'),
            ("W2", '$^"[-15]d', rb'   say \"hi\" now'),
            ("W3", '$^"[15"]d', rb'say \"hi\" now\"\"\"'),
            ("W4", '$^"[-6"]b', rb'\"\"\"a\b'),
            ("W5", '$^"[0]d', rb'say \"hi\" now'),
            ("W6", '$^"[$w]d', rb'say \"hi\" n'),
            ("W7", r"$^\^;^$[-14]s", rb"   cost $$5\; rm"),
            ("W8", r"$^\^;^$[14_]s", rb"cost $$5\; rm___"),
        ))

    def test_eight_bit(self):
        # Bytes above 127 are kept and can be quoted themselves.
        self.check((
            ("E1", '$ascii($^"e)', b"97 233 92 34 255"),
            ("E2", '$ascii($^"[6]e)', b"97 233 92 34 255 32 32"),
            ("E3", "$ascii($^\xe9e)", b"97 92 233 34 255"),
        ))

    def test_odd_prefixes(self):
        # $^ with nothing after it gives nothing and reads no further.
        output = self.run_commands(
            "/eval echo P1 $^",
            "/eval echo P2 $^^",
            '/eval echo P3 $^"',
            "/eval echo P4 $^^^",
            '/eval echo P5<$^">')
        for shown in (b"P1 ", b"P2 ", b"P3 ", b"P4 ", b"P5<>"):
            self.assertIn(b"\n" + shown + b"\n", output)

    def test_nested_values(self):
        # A value expanded inside another form is quoted once, on the
        # way out.  Positional arguments are quoted one by one.
        self.check((
            ("D1", "$^;($ref)", rb"a\;echo QUOTE-INJECTED"),
            ("D2", "$^;($($ref2))", rb"a\;echo QUOTE-INJECTED"),
            ("D3", r"$^\($refb)", rb"a\\b"),
            ("D4", "$^;[30]($ref)", rb"a\;echo QUOTE-INJECTED         "),
            ("D5", "$^;[-30]($ref)", rb"         a\;echo QUOTE-INJECTED"),
            ("D6", "$^;([5]v)", rb"a\;ech"),
            ("D7", "$^;(ref)", rb"v"),
            ("D8", "$^;{v}", rb"a\;echo QUOTE-INJECTED"),
            ("D9", "$^;[$w]v", rb"a\;echo QUO"),
            ("D10", "$^;left(3 $v)", rb"a\;e"),
        ))
        output = self.run_commands(
            "/alias pq echo D11<$^;0><$^;1-><$^;~><$^;-1><$^;*><$^;[4]0>",
            "/pq a;b c;d e;f")
        self.assertIn(rb"D11<a\;b><c\;d e\;f><e\;f><a\;b c\;d>"
                      rb"<a\;b c\;d e\;f><a\;b >" + b"\n", output)
        output = self.run_commands(
            "/alias pr echo D12<$^;1-2><$^;0-1>",
            "/pr a;b c;d e;f g;h")
        self.assertIn(rb"D12<c\;d e\;f><a\;b c\;d>" + b"\n", output)

    def test_structure_and_history(self):
        # A structure member, and a line from the command history.  The
        # history holds typed lines once HISTORY is set; the lookup skips
        # the command character.
        self.check((
            ("S1", "$^eSERVER(0)->NICKNAME", rb"bxr\evi\ew"),
        ))
        output = self.run_commands(
            "/set history 50",
            "/echo hist;mark",
            "/eval echo H1<$^;!echo h*!>")
        self.assertIn(rb"H1</echo hist\;mark>" + b"\n", output)

    def test_counts(self):
        # $^c@ and $^c# count the quoted value; the count is quoted
        # like any other text.  $^c(@name) expands @name inside the
        # parentheses, unquoted, and counts the value as it is.
        self.check((
            ("N1", "$^;@v", b"22"),
            ("N2", "$@v", b"21"),
            ("N3", "$^;#v", b"2"),
            ("N4", '$^"@d', b"14"),
            ("N5", "$^1@d", rb"\12"),
            ("N6", "$^;(@v)", b"21"),
        ))

    def test_backslash_in_value(self):
        # u holds a\;echo QUOTE-SECOND.  $^; quotes the ; but not the
        # backslash before it; $^\^; quotes both.
        self.check((
            ("B1", "$^;u", rb"a\\;echo QUOTE-SECOND"),
            ("B2", r"$^\^;u", rb"a\\\;echo QUOTE-SECOND"),
            ("B3", "$^;($refu)", rb"a\\;echo QUOTE-SECOND"),
            ("B4", r"$^\^;($refu)", rb"a\\\;echo QUOTE-SECOND"),
            ("B5", "$^;[24]u", rb"a\\;echo QUOTE-SECOND    "),
            ("B6", r"$^\^;[-24]u", rb"    a\\\;echo QUOTE-SECOND"),
        ))
        # With ; alone, the second parse DOES run the second command:
        # a\\; reads as a backslash, then a separator.  Pinned here so
        # that a change to it is seen.
        output = self.run_commands(
            "/eval eval echo X1<$^;u>",
            "/eval eval echo X2<$^;($refu)>",
            "/eval eval echo X3<$^;[24]u>")
        self.assertIn(b"\nX1<a\\\nQUOTE-SECOND>\n", output)
        self.assertIn(b"\nX2<a\\\nQUOTE-SECOND>\n", output)
        self.assertIn(b"\nX3<a\\\nQUOTE-SECOND    >\n", output)
        # With \ listed too, nothing else runs on a second or a third
        # parse; each parse takes away one level of backslashes.
        output = self.run_commands(
            r"/eval eval echo Y1<$^\^;u>",
            r"/eval eval eval echo Z1<$^\^;u>",
            r"/eval eval echo Y2<$^\^;($refu)>",
            r"/eval eval eval echo Z2<$^\^;($refu)>",
            r"/eval eval echo Y3<$^\^;[-24]u>",
            r"/eval eval eval echo Z3<$^\^;[-24]u>")
        for shown in (rb"Y1<a\;echo QUOTE-SECOND>",
                      rb"Z1<a;echo QUOTE-SECOND>",
                      rb"Y2<a\;echo QUOTE-SECOND>",
                      rb"Z2<a;echo QUOTE-SECOND>",
                      rb"Y3<    a\;echo QUOTE-SECOND>",
                      rb"Z3<    a;echo QUOTE-SECOND>"):
            self.assertIn(b"\n" + shown + b"\n", output)
        self.assertNotIn(b"\nQUOTE-SECOND", output)

    def test_parsed_again(self):
        # v holds no backslash, so quoting the ; is enough here for one
        # more parse: the text stays text.  See test_backslash_in_value
        # for a value that holds one.
        output = self.run_commands(
            "/eval eval echo R1<$^;v>",
            "/eval eval echo R2<$^$p>",
            "/eval eval echo R3<$p>",
            "/eval eval echo R4<$^;($ref)>",
            "/eval eval echo R5<$^;($($ref2))>")
        self.assertIn(b"\nR1<a;echo QUOTE-INJECTED>\n", output)
        self.assertIn(b"\nR4<a;echo QUOTE-INJECTED>\n", output)
        self.assertIn(b"\nR5<a;echo QUOTE-INJECTED>\n", output)
        # The second command did not run.
        self.assertNotIn(b"\nQUOTE-INJECTED", output)
        self.assertIn(b"\nR2<a$Nb>\n", output)
        # Unquoted, $N is expanded on the second parse.
        self.assertIn(b"\nR3<a>\n", output)

    def test_large_values(self):
        output = self.run_commands(
            "/assign x x",
            # x followed by BIG - 1 double quotes.
            f'/@ big = [$[{BIG}"]x]',
            '/@ q = [$^"big]',
            "/eval echo L1<$strlen($big)><$strlen($q)><$left(3 $q)>"
            f"<$right(2 $q)><$mid({BIG - 1} 2 $q)>",
            f'/@ q = [$^"[{WIDE}"]x]',
            "/eval echo L2<$strlen($q)><$left(3 $q)><$right(2 $q)>",
            f'/@ q = [$^"[-{WIDE}"]x]',
            "/eval echo L3<$strlen($q)><$left(2 $q)><$right(1 $q)>",
            f'/@ q = [$^"[{WIDE}]x]',
            "/eval echo L4<$strlen($q)><$left(2 $q)>",
            '/@ q = [$^_big]',
            "/eval echo L5<$strlen($q)>",
            "/@ q = []",
            "/@ big = []")
        for shown in (
                b"L1<%d><%d><x\\\"><\\\"><\\\">" % (BIG, 2 * BIG - 1),
                b"L2<%d><x\\\"><\\\">" % (2 * WIDE - 1),
                b"L3<%d><\\\"><x>" % (2 * WIDE - 1),
                b"L4<%d><x >" % WIDE,
                b"L5<%d>" % BIG):
            self.assertIn(b"\n" + shown + b"\n", output)


def index_names(module_h):
    text = module_h.read_text(encoding="latin-1")
    body = text[text.index("enum FUNCTION_VALUE"):]
    body = body[body.index("{") + 1:body.index("};")]
    body = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    body = re.sub(r"^\s*#.*$", "", body, flags=re.M)
    return set(re.findall(r"\b[A-Za-z_]\w*\b", body))


def make_output(build, *args):
    """Run make in the build tree's source/ and return what it prints.

    -o Makefile keeps make from remaking the Makefile (config.status),
    even with -B.  The caller's make flags are not passed on.
    """
    env = {k: v for k, v in os.environ.items()
           if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEFILES")}
    make = shlex.split(os.environ.get("MAKE") or "make")
    done = subprocess.run(
        make + ["--no-print-directory", "-C", str(build / "source"),
                "-o", "Makefile"] + list(args),
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    return done.stdout.decode("latin-1")


def compile_commands(build):
    """The compile commands of the configured build, one per object.

    The objects are those the build links: OBJECTS and TCL_OBJS for the
    client, WSERV_OBJECTS for wserv.  make -n -B prints how each is
    compiled, with the compiler, flags and per-file definitions of the
    configured Makefile.  expr.c and expr2.c are compiled as part of
    alias.c.
    """
    with tempfile.TemporaryDirectory(prefix="bitchx-objects-") as work:
        extra = Path(work) / "objects.mk"
        extra.write_text("bx-print-objects:\n"
                         "\t@echo $(OBJECTS) $(TCL_OBJS) $(WSERV_OBJECTS)\n")
        objects = sorted(set(make_output(
            build, "-s", "-f", "Makefile", "-f", str(extra),
            "bx-print-objects").split()))
    printed = make_output(build, "-n", "-B", *objects)
    commands = []
    for line in printed.replace("\\\n", " ").splitlines():
        words = shlex.split(line)
        if "-c" in words:
            commands.append(words)
    return objects, commands


# Indexes that are computed, not named.  With plugin support enabled
# (--with-plugins), modules.c sets or clears a table entry at the
# number a plugin passed, less the TABLE_PROC flag (0x8000 in
# module.h), after checking it against the size of the table.
COMPUTED_INDEXES = {
    "modules.c": {"mod_type & ~0x8000"},
}


class TableIndexes(unittest.TestCase):
    def test_calls_use_index_names(self):
        # A macro with the name of a table index (alias.c's DOUBLE_QUOTE)
        # turns a call through the table into a call of another function.
        # Each object of the configured build is preprocessed as make
        # compiles it.
        top = Path(__file__).resolve().parent.parent
        build = Path(os.environ.get("BX_BUILD_DIR")
                     or Path(network_regression.BINARY).parent.parent)
        if not (build / "source" / "Makefile").is_file():
            report("SKIP", f"no configured source/Makefile in {build}: "
                           "table index names not checked")
            return
        names = index_names(top / "include" / "module.h")
        self.assertIn("DOUBLE_QUOTE", names)
        objects, commands = compile_commands(build)
        self.assertEqual(len(commands), len(objects), objects)
        compiled = set()
        calls = 0
        for words in commands:
            i = words.index("-c")
            source = words[i + 1]
            compiled.add(Path(source).name)
            args = words[:i] + ["-E", "-P"] + words[i + 1:]
            if "-o" in args:
                j = args.index("-o")
                del args[j:j + 2]
            # Dependency flags from the configured CFLAGS would write
            # .d files into the build tree: drop them.
            kept = []
            skip = False
            for word in args:
                if skip:
                    skip = False
                elif word in ("-MF", "-MT", "-MQ"):
                    skip = True
                elif not re.fullmatch(r"-M[DPGM]*|-M[FTQ].+", word):
                    kept.append(word)
            args = kept
            with self.subTest(source=source):
                done = subprocess.run(
                    args, cwd=build / "source", stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, check=True)
                text = done.stdout.decode("latin-1")
                # global_table[] alone is the table's declaration.
                found = re.findall(r"\bglobal(?:_table)?\[([^\]]+)\]", text)
                calls += len(found)
                used = {" ".join(s.split()) for s in found}
                allowed = COMPUTED_INDEXES.get(Path(source).name, set())
                self.assertEqual(sorted(used - names - allowed), [])
        self.assertIn("alias.c", compiled)
        self.assertGreater(calls, 1000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
