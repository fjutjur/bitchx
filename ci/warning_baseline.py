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
# compiler-version: {version}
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
#
# compiler-version is the first line of `<compiler> --version` at record
# time. check fails with "compiler changed, re-record baseline" when the
# running compiler does not match, instead of treating reworded
# diagnostics as new warnings.
"""

VERSION_MARK = "# compiler-version: "


class Failure(Exception):
    """The baseline file or the build log cannot be checked. Exit 2."""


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
    """True for compiler and system paths that are not part of this tree.

    This is only consulted after an in-tree check. A checkout at
    /opt/bitchx is inside the tree even though the path starts with /opt.
    """
    raw = raw.strip()
    return (
        raw.startswith("<")
        or raw.startswith("/usr/")
        or raw.startswith("/lib/")
        or raw.startswith("/opt/")
    )


def tree_relative(raw: str, root: str):
    """Repo-relative path if an absolute path is inside root, else None.

    Does not require the file to exist. Callers try resolve_file first,
    which also accepts the relative names the compiler prints from
    source/. An absolute path under the repo root is in-tree even when
    an external-path prefix would otherwise claim it.
    """
    raw = raw.strip()
    if not raw or raw.startswith("<") or not os.path.isabs(raw):
        return None
    root_abs = os.path.abspath(root)
    path = os.path.abspath(os.path.normpath(raw))
    prefix = root_abs + os.sep
    if path != root_abs and not path.startswith(prefix):
        return None
    rel = os.path.relpath(path, root_abs).replace(os.sep, "/")
    if rel == "." or rel.startswith("../"):
        return None
    return rel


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
        # In-tree first. /opt/bitchx is a real checkout, not a system path.
        rel = resolve_file(raw_file, root, aliases)
        if rel is None:
            rel = tree_relative(raw_file, root)
        if rel is None:
            if is_external(raw_file):
                external += 1
                continue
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


def recorded_compiler_version(path: str) -> str:
    for line in read_text(path).splitlines():
        if line.startswith(VERSION_MARK):
            version = line[len(VERSION_MARK):].strip()
            if version:
                return version
    raise Failure(
        "%s has no compiler-version line. Re-record the baseline with this compiler."
        % path
    )


def version_failure(compiler: str, recorded: str, actual: str):
    """None when the compilers match. Otherwise a message and no warning diff.

    A different compiler rewords diagnostics. That is not a new warning
    in the source, and it must not be reported as one.
    """
    if recorded == actual:
        return None
    return (
        "compiler changed, re-record baseline\n"
        "  baseline: %s\n"
        "  this run: %s\n"
        "The warning text belongs to the compiler that recorded the baseline.\n"
        "Re-record: sh ci/build.sh && python3 ci/warning_baseline.py record --compiler %s build.log\n"
        % (recorded, actual, compiler)
    )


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
    path = baseline_path(compiler)
    mismatch = version_failure(
        compiler, recorded_compiler_version(path), compiler_version(compiler)
    )
    if mismatch:
        sys.stdout.write(mismatch)
        return 1
    baseline = load_baseline(path)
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

        # Fixing a warning (the key disappears) stays green. This is the
        # case the old live proof got wrong: it required the 917a04c
        # truncation site to still exist.
        fixed = _sample_log(work, unused + cast)
        status, text, _c, _m, _e = evaluate(fixed, counts, work, "gcc")
        expect(
            "fixing a warning stays green",
            status == 0 and "New warning" not in text,
            text,
        )

        opt_log = (
            "/opt/bitchx/source/numbers.c:82:1: warning: unused variable 'x' [-Wunused-variable]\n"
            "/usr/include/stdio.h:1:1: warning: unused parameter 'y' [-Wunused-parameter]\n"
            "/opt/llvm/include/h.h:1:1: warning: unused parameter 'z' [-Wunused-parameter]\n"
        )
        opt_sites, opt_problems, _opt_matched, opt_external = parse_log(opt_log, "/opt/bitchx")
        opt_files = {site[0] for site in opt_sites}
        expect(
            "a checkout under /opt is in the tree",
            opt_files == {"source/numbers.c"} and not opt_problems and opt_external == 2,
            "files=%s problems=%s external=%s" % (opt_files, opt_problems, opt_external),
        )
        expect(
            "/opt/bitchx is not confused with /opt/bitchx-other",
            tree_relative("/opt/bitchx-other/source/a.c", "/opt/bitchx") is None
            and tree_relative("/opt/bitchx/source/a.c", "/opt/bitchx") == "source/a.c",
        )

        same = version_failure("gcc", "gcc (Ubuntu 13.3.0) 13.3.0", "gcc (Ubuntu 13.3.0) 13.3.0")
        changed = version_failure("gcc", "gcc (Ubuntu 13.3.0) 13.3.0", "gcc (Ubuntu 14.0.0) 14.0.0")
        expect("the recorded compiler version matches", same is None)
        expect(
            "a different compiler asks for a re-record and is not a new warning",
            changed is not None
            and changed.startswith("compiler changed, re-record baseline\n")
            and "New warning" not in changed,
            changed or "",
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

    args = parser.parse_args(argv)
    try:
        if args.cmd == "self-test":
            return self_test()
        if args.cmd == "check":
            return check(args.compiler, args.log)
        if args.cmd == "record":
            return record(args.compiler, args.log)
    except Failure as exc:
        sys.stderr.write(str(exc).rstrip() + "\n")
        return 2
    raise Failure("unhandled command")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
