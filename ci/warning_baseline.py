#!/usr/bin/env python3
"""Shrink-only compiler-warning baseline for the gcc and clang CI builds.

A warning key is the repo-relative file, the warning flag, and the
normalized message text. Line and column numbers are not part of the
key. They move whenever someone inserts a line above the warning, which
would turn an ordinary edit into a failed build. The line number is
used only while one log is being read, so two identical messages in the
same file stay two sites; what is stored is that count. A higher count
or a new key fails. A lower count, or a key that disappeared, passes.

Re-record after a real reduction so the count cannot climb back:

    sh ci/build.sh && python3 ci/warning_baseline.py record --compiler gcc build.log

CI checks. It does not rewrite the baseline.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import tempfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(SCRIPT_DIR)
BASELINES = os.path.join(SCRIPT_DIR, "baselines")

COMPILERS = ("gcc", "clang")

# Substrings that must appear in a full ci/build.sh log. A partial log
# would otherwise look like every warning outside that log had been fixed,
# and the shrink-only check would pass.
REQUIRED_SNIPPETS = (
    "-Wextra",
    "-fdiagnostics-color=never",
    "-fmessage-length=0",
)
CARET_SNIPPETS = ("-fno-diagnostics-show-caret", "-fno-caret-diagnostics")

DIAG = re.compile(
    r"^(?P<file>[^:\n]+):(?P<line>\d+):(?:(?P<col>\d+):)?\s*warning:\s*(?P<msg>.*)$"
)
FLAG = re.compile(r"^(?P<body>.*)\s\[(?P<flag>-W[^\]]*)\]$")
FLAG_LEVEL = re.compile(r"=\d*$")

QUOTES = str.maketrans(
    {
        "\u2018": "'",
        "\u2019": "'",
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u201e": '"',
        "\u201f": '"',
        "\u00ab": '"',
        "\u00bb": '"',
        "\u2010": "-",
        "\u2011": "-",
        "\u2012": "-",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
        "\u00a0": " ",
        "\u2002": " ",
        "\u2003": " ",
        "\u2009": " ",
        "\u200a": " ",
    }
)

HEADER = """\
# Compiler warning baseline ({compiler})
# {version}
#
# Each row is one warning key and how many sites in that file produced
# it when the baseline was recorded:
#
#   file <TAB> warning flag <TAB> count <TAB> normalized message
#
# Line and column numbers are not stored. While a log is read, the line
# number separates two identical messages in the same file; the numbers
# are then discarded and the count is what is kept. Inserting a line, or
# shifting a column, does not change a row. A second copy of the same
# warning in that file increases the count and fails the check. The same
# header line included from many .c files is one site, not one per file.
#
# The check is shrink-only. A missing row or a lower count passes. A new
# row or a higher count fails. CI does not edit this file. After warnings
# are actually removed, re-record so they cannot creep back up to the old
# count:
#
#   sh ci/build.sh && python3 ci/warning_baseline.py record --compiler {compiler} build.log
#
# Normalization: curly quotes become ASCII, whitespace is collapsed, a
# flag's "=N" level is removed, and paths in the message are made
# relative to the repo root. System headers are not listed.
"""

# 917a04c changed this format. The signed conversion no longer fits in
# thing[4], which is the -Wformat-truncation site the analysis names.
HISTORY_OLD = b'snprintf(thing, sizeof thing, "%3.3d", -current_numeric);'
HISTORY_PARENT = b'snprintf(thing, sizeof thing, "%3.3u", -current_numeric);'
FRESH_MARK = "bx_ci_fresh_warning"
FRESH_SOURCE = (
    b"\nstatic int bx_ci_fresh_warning_probe(int bx_ci_fresh_warning_unused)\n"
    b"{\n"
    b"\tint bx_ci_fresh_warning_local = bx_ci_fresh_warning_unused;\n"
    b"\treturn 0;\n"
    b"}\n"
)


class Failure(Exception):
    """The gate or the proof cannot be trusted. Exit 2, not a warning miss."""


def baseline_path(compiler: str) -> str:
    if compiler not in COMPILERS:
        raise Failure("compiler must be gcc or clang, not %r" % compiler)
    return os.path.join(BASELINES, compiler + ".txt")


def read_text(path: str) -> str:
    with open(path, "rb") as handle:
        return handle.read().decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def normalize_flag(flag: str) -> str:
    flag = flag.strip()
    if "," in flag:
        flag = flag.split(",", 1)[0].strip()
    flag = FLAG_LEVEL.sub("", flag)
    if not flag.startswith("-W") or flag == "-W":
        return "(no-flag)"
    return flag


def normalize_message(msg: str, root: str) -> str:
    msg = msg.translate(QUOTES)
    root_abs = os.path.abspath(root)
    msg = msg.replace(root_abs + "/", "")
    # A message that names a sibling directory of the compile (cwd is
    # source/) should not depend on that relative spelling.
    msg = re.sub(r"(?<![\w./-])\.\./(include|source|dll)/", r"\1/", msg)
    msg = re.sub(r"\s+", " ", msg).strip()
    return msg


def resolve_file(raw: str, root: str, aliases: dict[str, str] | None) -> str | None:
    """Return a repo-relative path, or None if this file is not ours."""
    raw = raw.strip()
    if aliases:
        tried = [raw]
        if os.path.isabs(raw):
            tried.append(os.path.abspath(raw))
            try:
                tried.append(os.path.realpath(raw))
            except OSError:
                pass
        for key in tried:
            if key in aliases:
                raw = aliases[key]
                break
    root_abs = os.path.abspath(root)
    if os.path.isabs(raw):
        candidates = [raw]
    else:
        candidates = [
            os.path.join(root_abs, raw),
            os.path.join(root_abs, "source", raw),
            os.path.join(root_abs, "dll", raw),
        ]
    for candidate in candidates:
        candidate = os.path.abspath(os.path.normpath(candidate))
        if not candidate.startswith(root_abs + os.sep):
            continue
        if os.path.isfile(candidate):
            return os.path.relpath(candidate, root_abs).replace(os.sep, "/")
    return None


def is_external(raw: str) -> bool:
    raw = raw.strip()
    return (
        raw.startswith("<")
        or raw.startswith("/usr/")
        or raw.startswith("/lib/")
        or raw.startswith("/opt/")
    )


def parse_log(text: str, root: str, aliases: dict[str, str] | None = None):
    """Parse warning lines.

    sites is a set of (file, line, flag, message). Column is ignored on
    purpose: a one-character edit on the warning line moves it, and a
    header warning repeated from many translation units can be reported
    at slightly different columns. Two identical messages on different
    lines stay two sites because the line number is in the set.
    """
    sites = set()
    problems = []
    matched = 0
    external = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if ": warning:" not in line:
            continue
        matched += 1
        found = DIAG.match(line.strip())
        if not found:
            problems.append("unparsed warning, log line %d: %s" % (lineno, line.strip()[:240]))
            continue
        raw_file = found.group("file")
        msg = found.group("msg").strip()
        flag = "(no-flag)"
        flagged = FLAG.match(msg)
        if flagged and flagged.group("flag").startswith("-W"):
            msg = flagged.group("body").strip()
            flag = normalize_flag(flagged.group("flag"))
        if is_external(raw_file):
            external += 1
            continue
        rel = resolve_file(raw_file, root, aliases)
        if rel is None:
            problems.append(
                "warning in a file that is not in the tree, log line %d: %s"
                % (lineno, raw_file[:240])
            )
            continue
        sites.add(
            (
                rel,
                int(found.group("line")),
                flag,
                normalize_message(msg, root),
            )
        )
    return sites, problems, matched, external


def aggregate(sites) -> dict[tuple[str, str, str], int]:
    counts: dict[tuple[str, str, str], int] = {}
    for filename, _line, flag, message in sites:
        key = (filename, flag, message)
        counts[key] = counts.get(key, 0) + 1
    return counts


def load_baseline(path: str) -> dict[tuple[str, str, str], int]:
    text = read_text(path)
    counts: dict[tuple[str, str, str], int] = {}
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            raise Failure("%s:%d: expected 4 tab-separated fields" % (path, lineno))
        filename, flag, count_text, message = parts
        if not filename or not flag:
            raise Failure("%s:%d: empty file or flag" % (path, lineno))
        try:
            count = int(count_text)
        except ValueError as exc:
            raise Failure("%s:%d: count is not an integer" % (path, lineno)) from exc
        if count < 1:
            raise Failure("%s:%d: count must be at least 1" % (path, lineno))
        key = (filename, flag, message)
        if key in counts:
            raise Failure("%s:%d: duplicate key %s %s" % (path, lineno, filename, flag))
        counts[key] = count
    if not counts:
        raise Failure("%s: baseline is empty" % path)
    return counts


def compare(baseline, current):
    added = []
    increased = []
    removed = []
    decreased = []
    for key, count in sorted(current.items()):
        old = baseline.get(key)
        if old is None:
            added.append((key, count))
        elif count > old:
            increased.append((key, old, count))
        elif count < old:
            decreased.append((key, old, count))
    for key, old in sorted(baseline.items()):
        if key not in current:
            removed.append((key, old))
    return added, increased, removed, decreased


def full_build_errors(text: str) -> list[str]:
    errors = []
    if "\x1b[" in text:
        errors.append("build log contains color escapes; diagnostics must be plain text")
    for snippet in REQUIRED_SNIPPETS:
        if snippet not in text:
            errors.append("build log never uses %s; it is not a ci/build.sh log" % snippet)
    if not any(snippet in text for snippet in CARET_SNIPPETS):
        errors.append("build log does not disable caret diagnostics")
    if not re.search(r"(?:^|\s)-o BitchX(?:\s|$)", text, re.M):
        errors.append("build log does not link BitchX, so warnings from files that were not rebuilt would look removed")
    if not re.search(r"(?:^|\s)-o wserv(?:\s|$)", text, re.M):
        errors.append("build log does not link wserv, so warnings from files that were not rebuilt would look removed")
    return errors


def histogram(counts) -> list[tuple[str, int]]:
    by_flag: dict[str, int] = {}
    for (_filename, flag, _message), count in counts.items():
        by_flag[flag] = by_flag.get(flag, 0) + count
    return sorted(by_flag.items(), key=lambda item: (-item[1], item[0]))


def render(compiler, added, increased, removed, decreased, errors, current, baseline) -> str:
    lines = []
    if errors:
        lines.append("The build log cannot be checked against the %s baseline." % compiler)
        lines.extend(errors[:12])
        if len(errors) > 12:
            lines.append("... and %d more" % (len(errors) - 12))
        return "\n".join(lines) + "\n"
    if added or increased:
        lines.append(
            "New warning sites against the %s baseline (%d new keys, %d increased counts)."
            % (compiler, len(added), len(increased))
        )
        shown = 0
        for (filename, flag, message), count in added:
            if shown >= 40:
                break
            lines.append("  %s  %s  new, count %d" % (filename, flag, count))
            lines.append("    %s" % message)
            shown += 1
        for (filename, flag, message), old, count in increased:
            if shown >= 40:
                break
            lines.append("  %s  %s  count %d -> %d" % (filename, flag, old, count))
            lines.append("    %s" % message)
            shown += 1
        hidden = len(added) + len(increased) - shown
        if hidden > 0:
            lines.append("  ... and %d more" % hidden)
        lines.append("A removed warning is not a failure. This one was added.")
        lines.append(
            "Re-record only when the new warning is accepted: sh ci/build.sh && python3 ci/warning_baseline.py record --compiler %s build.log"
            % compiler
        )
        return "\n".join(lines) + "\n"
    current_sites = sum(current.values())
    base_sites = sum(baseline.values())
    lines.append(
        "%s baseline matches: %d sites, %d keys (baseline %d sites, %d keys)."
        % (compiler, current_sites, len(current), base_sites, len(baseline))
    )
    if removed or decreased:
        lines.append(
            "Below the baseline, which is allowed: %d keys gone, %d keys with a lower count."
            % (len(removed), len(decreased))
        )
        lines.append(
            "Re-record to keep that reduction: sh ci/build.sh && python3 ci/warning_baseline.py record --compiler %s build.log"
            % compiler
        )
    lines.append("Sites by flag:")
    for flag, count in histogram(current):
        lines.append("  %5d  %s" % (count, flag))
    return "\n".join(lines) + "\n"


def evaluate(log_text: str, baseline, root: str, compiler: str, require_full: bool = True):
    errors = full_build_errors(log_text) if require_full else []
    sites, problems, matched, external = parse_log(log_text, root)
    errors.extend(problems)
    current = aggregate(sites)
    added, increased, removed, decreased = compare(baseline, current)
    text = render(compiler, added, increased, removed, decreased, errors, current, baseline)
    status = 1 if errors or added or increased else 0
    return status, text, current, matched, external


def compiler_version(compiler: str) -> str:
    try:
        out = subprocess.run(
            [compiler, "--version"],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        return "version unknown (%s)" % exc
    line = (out.stdout or out.stderr or "").splitlines()
    return line[0].strip() if line else "version unknown"


def write_baseline(path: str, compiler: str, counts) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    header = HEADER.replace("{compiler}", compiler).replace("{version}", compiler_version(compiler))
    rows = []
    for (filename, flag, message), count in sorted(counts.items()):
        if "\t" in filename or "\t" in flag or "\t" in message or "\n" in message:
            raise Failure("a warning key contains a tab or newline and cannot be stored: %s" % filename)
        rows.append("%s\t%s\t%d\t%s\n" % (filename, flag, count, message))
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(header)
        handle.writelines(rows)
    os.replace(tmp, path)


def record(compiler: str, log_path: str) -> int:
    log_text = read_text(log_path)
    errors = full_build_errors(log_text)
    sites, problems, matched, external = parse_log(log_text, ROOT)
    errors.extend(problems)
    if errors:
        sys.stderr.write("Refusing to record.\n")
        for error in errors[:20]:
            sys.stderr.write(error + "\n")
        return 2
    counts = aggregate(sites)
    if not counts:
        sys.stderr.write("Refusing to record an empty warning set.\n")
        return 2
    path = baseline_path(compiler)
    write_baseline(path, compiler, counts)
    print(
        "recorded %s: %d warning lines, %d sites, %d keys, %d system-header warnings ignored -> %s"
        % (compiler, matched, sum(counts.values()), len(counts), external, path)
    )
    for flag, count in histogram(counts):
        print("  %5d  %s" % (count, flag))
    return 0


def check(compiler: str, log_path: str) -> int:
    baseline = load_baseline(baseline_path(compiler))
    status, text, _current, _matched, _external = evaluate(read_text(log_path), baseline, ROOT, compiler)
    sys.stdout.write(text)
    return status


def _touch_tree(root: str) -> None:
    for rel in ("source/numbers.c", "source/server.c", "include/modval.h"):
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8"):
            pass


def _sample_log(root: str, body: str, caret: str = "-fno-diagnostics-show-caret") -> str:
    return (
        "gcc -Wall -Wextra -fdiagnostics-color=never -fmessage-length=0 %s -c numbers.c\n"
        "gcc -o BitchX objects.o\n"
        "gcc -o wserv wserv.o\n%s"
    ) % (caret, body)


def self_test() -> int:
    failures = []

    def expect(name: str, cond: bool, detail: str = "") -> None:
        if cond:
            print("ok  " + name)
        else:
            failures.append(name)
            print("FAIL  " + name + (("  " + detail) if detail else ""))

    work = tempfile.mkdtemp(prefix="bx-warn-self-")
    extra = []
    try:
        _touch_tree(work)
        numbers = os.path.join(work, "source", "numbers.c")
        modval = os.path.join(work, "include", "modval.h")
        server = os.path.join(work, "source", "server.c")
        trunc = (
            "%s:82:43: warning: '%%3.3d' directive output may be truncated "
            "writing between 3 and 11 bytes into a region of size 4 [-Wformat-truncation=]\n"
        ) % numbers
        unused = "%s:10:8: warning: unused parameter ‘nick’ [-Wunused-parameter]\n" % numbers
        cast = "%s:107:18: warning: cast between incompatible function types [-Wcast-function-type]\n" % modval
        write = (
            "%s:227:5: warning: ignoring return value of ‘write’ [-Wunused-result]\n" % server
        )
        body = (
            "%s: In function 'numeric_banner':\n" % numbers
            + trunc
            + unused
            + cast
            + cast  # same header site included again
            + write
            + "/usr/include/stdio.h:1:1: warning: system header noise [-Wunused-parameter]\n"
        )
        log = _sample_log(work, body)
        sites, problems, matched, external = parse_log(log, work)
        counts = aggregate(sites)
        expect("parser finds no problems", not problems, "\n".join(problems))
        expect("system header dropped", external == 1)
        expect("repeated header include is one site", matched == 6 and sum(counts.values()) == 4, str(counts))
        trunc_key = [
            key
            for key in counts
            if key[0] == "source/numbers.c" and key[1] == "-Wformat-truncation"
        ]
        expect("format-truncation flag drops the = level", trunc_key == [
            (
                "source/numbers.c",
                "-Wformat-truncation",
                "'%3.3d' directive output may be truncated writing between 3 and 11 bytes into a region of size 4",
            )
        ], str(trunc_key))
        expect(
            "curly quotes become ASCII",
            ("source/numbers.c", "-Wunused-parameter", "unused parameter 'nick'") in counts,
            str(counts),
        )

        # Every line number moves. The keys must not.
        shifted = log.replace(":82:", ":582:").replace(":10:", ":510:").replace(":107:", ":610:").replace(":227:", ":727:")
        shifted_counts = aggregate(parse_log(shifted, work)[0])
        expect("line-number churn keeps the same keys", shifted_counts == counts)

        # Column churn on the same lines keeps the same keys, including the count.
        recolumn = log.replace(":43:", ":40:").replace(":8:", ":2:").replace(":18:", ":4:").replace(":5:", ":9:")
        expect("column churn keeps the same keys", aggregate(parse_log(recolumn, work)[0]) == counts)

        # A second identical message on another line is a new site.
        second = log + "%s:11:8: warning: unused parameter 'nick' [-Wunused-parameter]\n" % numbers
        second_counts = aggregate(parse_log(second, work)[0])
        nick = ("source/numbers.c", "-Wunused-parameter", "unused parameter 'nick'")
        expect("a second identical site increases the count", second_counts[nick] == 2 and counts[nick] == 1)

        status, text, _current, _matched, _external = evaluate(log, counts, work, "gcc")
        expect("today's log matches a baseline recorded from it", status == 0, text)

        status, text, _c, _m, _e = evaluate(shifted, counts, work, "gcc")
        expect("shifted lines still match", status == 0, text)

        status, text, _c, _m, _e = evaluate(second, counts, work, "gcc")
        expect("an increased count fails", status == 1 and "count 1 -> 2" in text, text)

        fresh = log + "%s:90:5: warning: unused variable 'bx_ci_fresh_warning_local' [-Wunused-variable]\n" % numbers
        status, text, _c, _m, _e = evaluate(fresh, counts, work, "gcc")
        expect("a new warning key fails", status == 1 and "bx_ci_fresh_warning_local" in text, text)

        # The write() warning is gone. That is a shrink, not a failure.
        shrunk = _sample_log(work, trunc + unused + cast)
        status, text, _c, _m, _e = evaluate(shrunk, counts, work, "gcc")
        expect("removing a warning passes", status == 0 and "keys gone" in text, text)

        # Same warning text, written with an absolute path inside the message,
        # from two different build directories.
        msg_a = "called from %s/source/server.c" % work
        other = tempfile.mkdtemp(prefix="bx-warn-self-")
        extra.append(other)
        _touch_tree(other)
        other_numbers = os.path.join(other, "source", "numbers.c")
        log_a = _sample_log(
            work,
            "%s:1:1: warning: %s [-Wunused-parameter]\n" % (numbers, msg_a),
        )
        log_b = _sample_log(
            other,
            "%s:1:1: warning: called from %s/source/server.c [-Wunused-parameter]\n"
            % (other_numbers, other),
        )
        keys_a = aggregate(parse_log(log_a, work)[0])
        keys_b = aggregate(parse_log(log_b, other)[0])
        expect("absolute paths inside the message do not depend on the build directory", keys_a == keys_b, "%s vs %s" % (keys_a, keys_b))

        relative = _sample_log(
            work,
            "../include/modval.h:107:18: warning: cast between incompatible function types [-Wcast-function-type]\n"
            "numbers.c:82:43: warning: unused parameter 'nick' [-Wunused-parameter]\n",
        )
        rel_counts = aggregate(parse_log(relative, work)[0])
        expect(
            "relative paths from source/ resolve into the tree",
            ("include/modval.h", "-Wcast-function-type", "cast between incompatible function types") in rel_counts
            and ("source/numbers.c", "-Wunused-parameter", "unused parameter 'nick'") in rel_counts,
            str(rel_counts),
        )

        partial = "gcc -Wall -Wextra -c numbers.c\n" + trunc
        status, text, _c, _m, _e = evaluate(partial, counts, work, "gcc")
        expect("a partial log is not treated as a shrink", status == 1 and "does not link" in text, text)

        colored = log.replace("-fdiagnostics-color=never", "-fdiagnostics-color=never\n\x1b[01;35m")
        # The required snippet is still present; the escape must fail the check.
        status, text, _c, _m, _e = evaluate(colored, counts, work, "gcc")
        expect("color escapes fail the check", status == 1 and "color" in text, text)

        unparsed = log + "cc1: warning: unrecognized command-line option '-fnope'\n"
        status, text, _c, _m, _e = evaluate(unparsed, counts, work, "gcc")
        expect("a warning line with no location fails the check", status == 1 and "unparsed" in text, text)

        level = log.replace("[-Wformat-truncation=]", "[-Wformat-truncation=1]")
        expect(
            "flag level =1 is the same flag",
            aggregate(parse_log(level, work)[0]) == counts,
        )
    finally:
        for directory in [work, *extra]:
            for dirpath, _dirnames, filenames in os.walk(directory, topdown=False):
                for filename in filenames:
                    os.remove(os.path.join(dirpath, filename))
                if os.path.isdir(dirpath):
                    os.rmdir(dirpath)

    if failures:
        print("self-test failed: %s" % ", ".join(failures))
        return 1
    print("self-test passed")
    return 0


def _make_compile_line(source_dir: str) -> list[str]:
    proc = subprocess.run(
        ["make", "-n", "-B", "numbers.o"],
        cwd=source_dir,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise Failure("make -n -B numbers.o failed:\n%s" % proc.stderr)
    chosen = None
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if " -c " in stripped and stripped.endswith("numbers.c"):
            chosen = stripped
    if chosen is None:
        raise Failure("no numbers.c compile line in make -n output:\n%s" % proc.stdout)
    args = shlex.split(chosen)
    if not args or args[-1] != "numbers.c":
        raise Failure("compile line does not end in numbers.c: %s" % chosen)
    return args


def compile_numbers(source: bytes, root: str) -> dict[tuple[str, str, str], int]:
    """Compile a throwaway copy of numbers.c the way this build compiles it.

    The object file is not the one `make check` runs. Nothing under source/
    is modified.
    """
    source_dir = os.path.join(root, "source")
    if not os.path.isfile(os.path.join(source_dir, "Makefile")):
        raise Failure("source/Makefile is missing; run sh ci/build.sh first")
    args = _make_compile_line(source_dir)
    handle = tempfile.NamedTemporaryFile(prefix="bx-warn-", suffix=".c", delete=False)
    src = handle.name
    try:
        handle.write(source)
        handle.close()
        obj = src + ".o"
        args[-1] = src
        args.extend(["-o", obj])
        env = os.environ.copy()
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        compiled = subprocess.run(
            args,
            cwd=source_dir,
            env=env,
            check=False,
            capture_output=True,
        )
        out = compiled.stderr.decode("utf-8", "replace") + compiled.stdout.decode("utf-8", "replace")
        if compiled.returncode != 0:
            raise Failure("probe compile of numbers.c failed:\n%s" % out)
        aliases = {}
        for path in (src, os.path.abspath(src), os.path.realpath(src)):
            aliases[path] = "source/numbers.c"
        sites, problems, _matched, _external = parse_log(out, root, aliases)
        if problems:
            raise Failure("probe diagnostics could not be parsed:\n%s" % "\n".join(problems))
        counts = aggregate(sites)
        return {key: count for key, count in counts.items() if key[0] == "source/numbers.c"}
    finally:
        for path in (src, src + ".o"):
            if os.path.exists(path):
                os.remove(path)


def _truncation_count(counts) -> int:
    return sum(
        count
        for (filename, flag, _message), count in counts.items()
        if filename == "source/numbers.c" and flag == "-Wformat-truncation"
    )


def _replace_file(counts, filename, replacement):
    out = {key: count for key, count in counts.items() if key[0] != filename}
    out.update(replacement)
    return out


def _drift_mentions(added, increased, filename: str, flag: str) -> bool:
    for (key_file, key_flag, _message), _count in added:
        if key_file == filename and key_flag == flag:
            return True
    for (key_file, key_flag, _message), _old, _count in increased:
        if key_file == filename and key_flag == flag:
            return True
    return False


def prove(compiler: str, log_path: str) -> int:
    """Show the gate rejects a new site, and would have rejected 917a04c on gcc."""
    log_text = read_text(log_path)
    errors = full_build_errors(log_text)
    if errors:
        raise Failure("\n".join(errors))
    sites, problems, _matched, _external = parse_log(log_text, ROOT)
    if problems:
        raise Failure("\n".join(problems[:12]))
    current = aggregate(sites)
    baseline = load_baseline(baseline_path(compiler))
    base_added, base_increased, _removed, _decreased = compare(baseline, current)
    if base_added or base_increased:
        raise Failure("the build log is already past the baseline; prove nothing until that is fixed")

    original = open(os.path.join(ROOT, "source", "numbers.c"), "rb").read()
    if original.count(HISTORY_OLD) != 1:
        raise Failure("source/numbers.c no longer has the 917a04c snprintf line; the historical proof needs an update")
    fresh_counts = compile_numbers(original + FRESH_SOURCE, ROOT)
    fresh_tree = _replace_file(current, "source/numbers.c", fresh_counts)
    added, increased, _removed, _decreased = compare(baseline, fresh_tree)
    fresh_text = render(compiler, added, increased, [], [], [], fresh_tree, baseline)
    named = any(FRESH_MARK in key[2] for key, _count in added) or any(
        FRESH_MARK in key[2] for key, _old, _count in increased
    )
    if not (added or increased) or not named:
        sys.stdout.write(fresh_text)
        raise Failure("the gate accepted an unused function that is not in the baseline")
    print("proof: a fresh warning in source/numbers.c is rejected")
    for (filename, flag, message), count in added:
        if FRESH_MARK in message:
            print("  %s  %s  new, count %d" % (filename, flag, count))
            print("    %s" % message)
    for (filename, flag, message), old, count in increased:
        if FRESH_MARK in message:
            print("  %s  %s  count %d -> %d" % (filename, flag, old, count))
            print("    %s" % message)

    today = _truncation_count(current)
    if today == 0:
        if compiler == "gcc":
            raise Failure("gcc did not report -Wformat-truncation in source/numbers.c; the 917a04c proof is stale")
        print("proof: %s does not report -Wformat-truncation in source/numbers.c; the gcc job covers 917a04c" % compiler)
        return 0

    parent_counts = compile_numbers(original.replace(HISTORY_OLD, HISTORY_PARENT, 1), ROOT)
    parent_today = _truncation_count(parent_counts)
    if parent_today >= today:
        raise Failure(
            "the parent form of 917a04c (%3.3u) still has %d -Wformat-truncation site(s) in source/numbers.c; today has %d"
            % (parent_today, today)
        )
    parent_tree = _replace_file(current, "source/numbers.c", parent_counts)
    added, increased, removed, decreased = compare(parent_tree, current)
    if not _drift_mentions(added, increased, "source/numbers.c", "-Wformat-truncation"):
        raise Failure("the gate did not flag the format-truncation site 917a04c added")
    in_baseline = any(
        filename == "source/numbers.c" and flag == "-Wformat-truncation"
        for filename, flag, _message in baseline
    )
    if not in_baseline:
        raise Failure("the committed baseline does not contain the 917a04c site")
    print(
        "proof: 917a04c would have failed this gate "
        "(source/numbers.c -Wformat-truncation sites %d with %%3.3u, %d with %%3.3d)"
        % (parent_today, today)
    )
    for (filename, flag, message), count in added:
        if filename == "source/numbers.c" and flag == "-Wformat-truncation":
            print("  %s  %s  new, count %d" % (filename, flag, count))
            print("    %s" % message)
    for (filename, flag, message), old, count in increased:
        if filename == "source/numbers.c" and flag == "-Wformat-truncation":
            print("  %s  %s  count %d -> %d" % (filename, flag, old, count))
            print("    %s" % message)
    if removed or decreased:
        print(
            "  (the parent form also had %d key(s) today's file does not; a shrink would have passed)"
            % (len(removed) + len(decreased))
        )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Check or record the compiler warning baseline.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("self-test", help="run the gate against synthetic logs")

    check_p = sub.add_parser("check", help="fail if the log has a warning the baseline does not allow")
    check_p.add_argument("--compiler", required=True, choices=COMPILERS)
    check_p.add_argument("log")

    record_p = sub.add_parser("record", help="overwrite the baseline from a full ci/build.sh log")
    record_p.add_argument("--compiler", required=True, choices=COMPILERS)
    record_p.add_argument("log")

    prove_p = sub.add_parser("prove", help="compile a fresh warning and the parent of 917a04c")
    prove_p.add_argument("--compiler", required=True, choices=COMPILERS)
    prove_p.add_argument("log")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return self_test()
        if args.cmd == "check":
            return check(args.compiler, args.log)
        if args.cmd == "record":
            return record(args.compiler, args.log)
        if args.cmd == "prove":
            return prove(args.compiler, args.log)
    except Failure as exc:
        sys.stderr.write(str(exc).rstrip() + "\n")
        return 2
    raise Failure("unhandled command")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
