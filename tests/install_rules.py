#!/usr/bin/env python3
"""Check local and staged installs, failed copies and compression.

Usage: python3 tests/install_rules.py /absolute/path/to/BitchX

Runs install targets of the build tree (BX_BUILD_DIR, else the tree the
client lies in).  Where the files go is fixed by the test, not taken
from the configuration:

 - Every make run gets HOME set to a fresh temporary directory, and only
   make's own flags and DESTDIR are dropped from the environment.
 - installscript, installtranslation, installhelp, installman and installdll
   run with DESTDIR in the temporary directory and with every directory
   variable they use (bindir, IRCLIB, mandir, TRANSLATION_PATH,
   INSTALL_SCRIPT, HELPDIR, PLUGINDIR) set on the command line to a
   plain path.  Relative staging runs in a temporary copy of the build
   with small source fixtures, so even a misplaced copy stays there.
 - install_local runs with local_dir in the temporary directory.  Its
   data and plugin directory is the configured DEFAULT_CTOOLZ_DIR, which
   must be "~/" and a plain relative path, so that it lies below the
   temporary HOME; it is not overridden, because the client compiles it
   in.  The test refuses to run (SKIP) when that, the temporary directory
   or a file name used in a destination is not plain: names of letters,
   digits, ".", "_", "+" and "-", none of them "." or "..".
 - install_local depends on "all".  The test refuses to run (failure)
   unless make -q finds every generated Makefile (top, dll, source and
   each configured plugin directory), then the client and every
   configured plugin, up to date, so that it builds nothing.

Two checks look for mistakes in the above; they do not replace it.
Before each run, the make -n output is read for absolute paths outside
the temporary directory and for "~/" words, which must lie in the
temporary HOME.  Words with "=" (variable values passed to sub-makes),
the install program, /dev/null and paths inside the build and source
trees are not reported; for those trees, every file and directory is
listed with its type, size and modification time (not its permissions)
before and after each run, from after the make -q checks on, and any
that appears, disappears or changes there fails the test.  Anything
written elsewhere would not be seen.

install_local ran make in dll/ without a target, which builds the plugins
and installs none.  Every configured plugin must now be in
DEFAULT_CTOOLZ_DIR/plugins under the temporary HOME, with a different
local_dir and with a DESTDIR in the environment, which must not be used,
and nothing may be at local_dir/<the configured data directory name>
(.BitchX).  The separate dll/install_local target uses local_dir/.BitchX/plugins.
A build configured without plugins has none to check; that part then
does not apply and is not reported as skipped.

installscript, installtranslation and installman ignored the status of
their copies, and their loops went on after a failed one.  Each rule now
runs once into an empty directory, where it must succeed and copy every
file (compressed or not), and once with an empty directory in the place
of one file it copies, which no install program overwrites, as root or
not: the make must fail, and a loop must not go on to the files after
that one.  The obstacle stops the copy before any compression, so
these checks work with or without the compressors.  A separate check
forces bzip2 to fail and verifies the gzip contents.
"""
import gzip
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

from compat import makefile_vars, report

SRC = Path(__file__).resolve().parent.parent
if len(sys.argv) != 2:
    sys.exit("usage: install_rules.py /path/to/BitchX")
BUILD = Path(os.environ.get("BX_BUILD_DIR")
             or Path(sys.argv[1]).resolve().parent.parent).resolve()
TOP = makefile_vars(BUILD / "Makefile")
DLL = makefile_vars(BUILD / "dll" / "Makefile")
PLUGINS = DLL.get("PLUGINS", "").split()
MAKE = shlex.split(TOP.get("MAKE_BIN") or "make")
INSTALL_PROG = shlex.split(TOP["INSTALL"])[0]
PLAIN_WORD = re.compile(r"[A-Za-z0-9._+-]*\Z")


def plain_word(word):
    return PLAIN_WORD.match(word) and word not in (".", "..")


def plain_path(path):
    """An absolute path of plain names, none of them "." or ".."."""
    parts = path.split("/")
    return len(parts) > 1 and parts[0] == "" and all(p and plain_word(p) for p in parts[1:])


# Where installdirs and the install rules put files, below DESTDIR.
COPY_DIRS = {
    "bindir": "/bin",
    "IRCLIB": "/lib/bx",
    "mandir": "/man",
    "TRANSLATION_PATH": "/lib/bx/translation",
    "INSTALL_SCRIPT": "/lib/bx/script",
    "HELPDIR": "/lib/bx/help",
}
ASSIGNMENT = re.compile(r"\S*=\S*")
ABSOLUTE = re.compile(r"(?<![\w.~])/[^\s'\";|)\\]+")
TILDE = re.compile(r"(?<![\w./])~(/[^\s'\";|)\\]*)?")


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def skip(text):
    report("SKIP", text)
    sys.exit(77)


def inside(path, top):
    path = os.path.normpath(path)
    return path == str(top) or path.startswith(str(top) + os.sep)


def tree_state(scratch):
    """Every file and directory of the build and source trees, with its
    type, size and modification time."""
    state = {}
    for top in {BUILD, SRC}:
        for where, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d != ".git"
                       and not inside(os.path.join(where, d), scratch)]
            for name in dirs + files:
                path = os.path.join(where, name)
                st = os.lstat(path)
                state[path] = (stat.S_IFMT(st.st_mode), st.st_size, st.st_mtime_ns)
    return state


def make(scratch, args, env, setup=None, cwd=BUILD):
    """Run make ARGS in cwd with the checks described above;
    SETUP runs after the dry run, just before the real one."""
    before = tree_state(scratch)
    dry = subprocess.run(MAKE + ["-n"] + args, cwd=cwd, env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, text=True)
    require(dry.returncode == 0, dry.stdout[-3000:])
    words = ASSIGNMENT.sub(" ", dry.stdout)
    # The absolute-path case pattern and shell basename removal are
    # shell syntax, not paths to read or write.
    words = words.replace('""|/*)', "").replace('##*/}', "")
    paths = ABSOLUTE.findall(words)
    paths += [env["HOME"] + (m.group(1) or "") for m in TILDE.finditer(words)]
    for path in paths:
        if path in (INSTALL_PROG, "/dev/null") or inside(path, scratch) \
                or inside(path, BUILD) or inside(path, SRC):
            continue
        sys.exit(f"make -n {' '.join(args)} names {path}, outside {scratch}; "
                 "not running it")
    if setup:
        setup()
    done = subprocess.run(MAKE + args, cwd=cwd, env=env,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE)
    after = tree_state(scratch)
    changed = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    require(not changed, f"make {' '.join(args)} changed the build or source tree: {changed[:20]}")
    return done


def up_to_date(env):
    """make -q on each generated Makefile, then on the client and each
    plugin.  A Makefile named as a goal is not remade under -q; with
    "all" as the only goal, make would first run config.status for an
    out-of-date one."""
    dirs = [BUILD / "source"] + [BUILD / "dll" / p for p in PLUGINS]
    checks = [(d, "Makefile") for d in [BUILD, BUILD / "dll"] + dirs]
    checks += [(d, "all") for d in dirs]
    for where, target in checks:
        q = subprocess.run(MAKE + ["-q", target], cwd=where, env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
        if q.returncode == 1:
            sys.exit(f"{where}: make -q {target} says the build is not up to date; "
                     f"run make in {BUILD} first")
        if q.returncode:
            sys.exit(f"{where}: make -q {target} failed with status {q.returncode}:\n"
                     + q.stdout[-3000:])


def installed(directory, name):
    """The installed copy of NAME, plain or compressed, or None."""
    for suffix in ("", ".bz2", ".gz"):
        if (directory / (name + suffix)).is_file():
            return directory / (name + suffix)
    return None


def install_local(scratch, env):
    home = Path(env["HOME"])
    local = scratch / "local"
    stray = scratch / "stray"
    ctoolz = TOP["DEFAULT_CTOOLZ_DIR"]
    data = home / ctoolz[2:]
    if not ctoolz.startswith("~/") or not plain_path(ctoolz[1:]) \
            or not inside(str(data), home) or data == home:
        skip(f"DEFAULT_CTOOLZ_DIR is {ctoolz!r}, not ~/ and a plain path")
    files = ["VERSION", "_VERSION_", "EXEEXT", "SHLIB_SUFFIX",
             "DEFAULT_BITCHX_HELP_FILE", "DEFAULT_BITCHX_IRCNAME_FILE",
             "DEFAULT_BITCHX_QUIT_FILE", "DEFAULT_BITCHX_KICK_FILE",
             "DEFAULT_BITCHX_KILL_FILE"]
    names = {n: TOP.get(n, DLL.get(n, "")) for n in files}
    names.update({p: makefile_vars(BUILD / "dll" / p / "Makefile")["PLUGIN_NAME"]
                  for p in PLUGINS})
    for name, value in names.items():
        if not (plain_word(value) and (value or name == "EXEEXT")):
            skip(f"{name} is {value!r}, not a plain file name")
    done = make(scratch, ["install_local", f"local_dir={local}"],
                dict(env, DESTDIR=str(stray)))
    require(done.returncode == 0, done.stderr[-3000:])
    require((local / "bin" / (names["VERSION"] + names["EXEEXT"])).is_file(),
            "missing local binary")
    require((data / names["DEFAULT_BITCHX_HELP_FILE"]).is_file(), "missing local help")
    require(not stray.exists(), "install_local used DESTDIR")
    if not PLUGINS:
        print("install_local: this build has no plugins; the plugin check does not apply")
        return []
    want = sorted(names[p] + names["SHLIB_SUFFIX"] for p in PLUGINS)
    plugins = data / "plugins"
    check_plugins(plugins, want)
    require(not (local / ctoolz[2:]).exists(), "plugins went under local_dir")
    print(f"PASS install_local installs the {len(want)} configured plugins "
          "in DEFAULT_CTOOLZ_DIR/plugins and ignores DESTDIR")
    return want


def check_plugins(plugins, want):
    missing = [name for name in want if not (plugins / name).is_file()]
    require(not missing, f"not installed in {plugins}: {missing}")


def dll_local(scratch, env, want):
    local = scratch / "dll-local"
    plugins = local / ".BitchX" / "plugins"
    stray = scratch / "dll-stray"
    done = make(scratch, ["-s", "-C", "dll", "install_local", f"local_dir={local}",
                          f"DESTDIR={stray}"], env)
    require(done.returncode == 0, done.stderr[-3000:])
    require(not stray.exists(), "dll/install_local used DESTDIR")
    check_plugins(plugins, want)
    require(f"located in {plugins}".encode() in done.stdout, f"wrong location: {done.stdout!r}")
    print("PASS dll/install_local installs and reports plugins under local_dir")


RULES = (
    ("installscript", SRC / "script", COPY_DIRS["INSTALL_SCRIPT"]),
    ("installtranslation", SRC / "data" / "translation", COPY_DIRS["TRANSLATION_PATH"]),
    ("installman", SRC / "doc", COPY_DIRS["mandir"] + "/man1"),
)
DIR_ARGS = [f"{name}={value}" for name, value in COPY_DIRS.items()]


def sources(rule, srcdir):
    if rule == "installman":
        return ["BitchX.1"]
    return sorted(p.name for p in srcdir.iterdir())


def copy_rules(scratch, env):
    good = scratch / "good"
    done = make(scratch, [r for r, _, _ in RULES] + DIR_ARGS + [f"DESTDIR={good}"], env)
    require(done.returncode == 0, done.stderr[-3000:])
    for rule, srcdir, dest in RULES:
        target = Path(str(good) + dest)
        for name in sources(rule, srcdir):
            require(installed(target, name), f"{rule} did not install {name} in {target}")
    print("PASS installscript, installtranslation and installman copy every file")

    for rule, srcdir, dest in RULES:
        names = sources(rule, srcdir)
        blocked = names[len(names) // 2]
        root = scratch / ("blocked-" + rule)
        target = Path(str(root) + dest)
        done = make(scratch, [rule] + DIR_ARGS + [f"DESTDIR={root}"], env,
                    setup=lambda: (target / blocked).mkdir(parents=True))
        require(done.returncode != 0, f"{rule} succeeded although {blocked} could not be copied")
        later = [n for n in names[names.index(blocked) + 1:] if installed(target, n)]
        require(not later, f"{rule} went on after {blocked} failed: {later}")
        print(f"PASS {rule} fails, and stops, when {blocked} cannot be copied")


# The real help tree has just one top-level file.  Give both loops an
# early file and a later one, including names with spaces for compression.
FIXTURES = {
    "help": (COPY_DIRS["HELPDIR"], ["first", "last file", "nested/first", "nested/last file"]),
    "doc": (COPY_DIRS["mandir"] + "/man1", ["BitchX.1"]),
    "data/translation": (COPY_DIRS["TRANSLATION_PATH"], ["one", "two words"]),
    "script": (COPY_DIRS["INSTALL_SCRIPT"], ["sample script"]),
}


def fixture(scratch):
    work = scratch / "fixture"
    for src, (_, names) in FIXTURES.items():
        for name in names:
            path = work / src / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{src}/{name}\n")
    (work / "macros").mkdir()
    shutil.copy2(SRC / "macros/mkinstalldirs", work / "macros")
    return work


def help_failure(scratch, env, work, blocked):
    root = scratch / ("blocked-help-" + blocked.replace("/", "-"))
    target = root / COPY_DIRS["HELPDIR"][1:]
    obstacle = target / blocked
    if blocked == "empty":
        # Fail mkinstalldirs even as root, with no files to copy there.
        (work / "help/empty").mkdir()
        obstacle.parent.mkdir(parents=True)
        obstacle.touch()
    else:
        obstacle.mkdir(parents=True)
    done = make(scratch, ["installhelp", f"top_srcdir={work}", f"DESTDIR={root}"]
                + DIR_ARGS, env)
    require(done.returncode != 0, f"installhelp succeeded despite blocked {obstacle}")
    require(not installed(obstacle.parent, "last file"), f"copy continued after {obstacle}")
    print(f"PASS installhelp stops at blocked {obstacle.relative_to(target)}")


def compression(scratch, env, work):
    root = scratch / "compression"
    stub = scratch / "bzip2"
    stub.write_text("#!/bin/sh\nexit 1\n")
    stub.chmod(0o755)
    done = make(scratch, ["installhelp", "installman", "installtranslation",
                          f"top_srcdir={work}", f"DESTDIR={root}"] + DIR_ARGS,
                dict(env, PATH=str(scratch) + os.pathsep + env["PATH"]))
    require(done.returncode == 0, done.stderr[-3000:])
    missing = []
    for src, (dest, names) in FIXTURES.items():
        if src == "script":
            continue
        target = root / dest[1:]
        for name in names:
            gz = target / (name + ".gz")
            if installed(target, name) != gz:
                missing.append(name)
            else:
                require(gzip.decompress(gz.read_bytes()) == (work / src / name).read_bytes(),
                        f"wrong contents in {gz}")
    require(not missing, f"no gzip fallback for {missing}")
    print("PASS gzip retries every help file, man page and translation after bzip2 fails")


def empty_compression(scratch, env):
    empty = scratch / "empty"
    for directory in ("help", "doc", "data/translation", "macros"):
        (empty / directory).mkdir(parents=True)
    shutil.copy2(SRC / "macros/mkinstalldirs", empty / "macros")
    # An already compressed translation also leaves no files to compress.
    archive = empty / "data/translation/table.gz"
    archive.write_bytes(gzip.compress(b"table"))
    args = [f"top_srcdir={empty}", f"DESTDIR={empty}/stage"] + DIR_ARGS
    # mkinstalldirs prints each directory it creates.  Make them first.
    done = make(scratch, ["installdirs"] + args, env)
    require(done.returncode == 0, done.stderr[-3000:])
    done = make(scratch, ["-s", "installhelp", "installman", "installtranslation"] + args, env)
    require(done.returncode == 0, done.stderr[-3000:])
    require(not done.stdout, f"empty compression wrote {len(done.stdout)} bytes to stdout")
    table = empty / "stage" / COPY_DIRS["TRANSLATION_PATH"][1:] / archive.name
    require(table.read_bytes() == archive.read_bytes(), "recompressed a .gz file")
    print("PASS empty compression writes no bytes to stdout")


def permissions(scratch, env, work, rule, src):
    root = scratch / rule
    dest, names = FIXTURES[src]
    target = root / dest[1:]
    subdir = target / "unrelated-dir"
    subdir.mkdir(parents=True)
    exe = target / "unrelated"
    exe.write_text("keep me")
    for path in (exe, subdir):
        path.chmod(0o755)
    # Force the installed copies to need chmod even with the usual install -m 644.
    done = make(scratch, [rule, f"top_srcdir={work}", f"DESTDIR={root}",
                          "INSTALL_DATA=$(INSTALL) -m 755"] + DIR_ARGS, env)
    require(done.returncode == 0, done.stderr[-3000:])
    for name in names:
        copy = installed(target, name)
        require(copy and not (copy.stat().st_mode & 0o111), f"missing or executable: {name}")
    changed = [p for p in (exe, subdir)
               if not p.exists() or stat.S_IMODE(p.stat().st_mode) != 0o755]
    require(not changed, f"{rule} removed or changed permissions on {changed}")
    require(exe.read_text() == "keep me", f"{rule} changed {exe}")
    print(f"PASS {rule} preserves unrelated executables and directories")


def relative_stage(scratch, env, work, want):
    # Run even the broken recipes under scratch, including recursive makes.
    for tree, names in ((BUILD, ("Makefile", "config.status", ".config.h")),
                        (SRC, ("configure", "Makefile.in", "source/Makefile.in",
                               "source/private_file.c", "include/private_file.h"))):
        for name in names:
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(tree / name, work / name)
    shutil.copytree(SRC / "dll", work / "dll")
    if want and BUILD != SRC:
        shutil.copytree(BUILD / "dll", work / "dll", dirs_exist_ok=True)
    root = work / "stage-rel"
    args = ["srcdir=.", f"top_srcdir={work}", "DESTDIR=stage-rel"] + DIR_ARGS
    if want:
        # The sub-make prints the unstaged PLUGINDIR as well.  Keep it
        # under scratch so the dry-run check can validate that path too.
        plugins = scratch / "plugins"
        args += ["installdll", f"PLUGINDIR={plugins}"]
    done = make(scratch, ["installdirs", "installhelp", "installman", "installscript",
                          "installtranslation"] + args, env, cwd=work)
    require(done.returncode == 0, done.stderr[-3000:])
    if want:
        check_plugins(root / plugins.relative_to("/"), want)
    require(list(work.rglob("stage-rel")) == [root], "misplaced relative DESTDIR")
    for dest, names in FIXTURES.values():
        target = root / dest[1:]
        for name in names:
            require(installed(target, name), f"missing {target / name}")
    require((root / "bin").is_dir(), "missing staged bin directory")
    print("PASS relative DESTDIR stages every install under one root")


def writable(path):
    """Let the temporary tree be removed whatever modes a rule left."""
    for top, dirs, _ in os.walk(path):
        for d in dirs:
            p = os.path.join(top, d)
            os.chmod(p, os.stat(p).st_mode | stat.S_IRWXU)


scratch = Path(tempfile.mkdtemp(prefix="bitchx-install-")).resolve()
try:
    if not plain_path(str(scratch)):
        skip(f"the temporary directory {scratch} is not a plain path")
    home = scratch / "home"
    home.mkdir()
    # Sub-makes would otherwise inherit an outer make's flags and a
    # DESTDIR meant for something else; a C locale fixes the order of the
    # shell's globs for the loop checks.
    env = {k: v for k, v in os.environ.items()
           if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEFILES",
                        "GNUMAKEFLAGS", "DESTDIR")}
    env.update(HOME=str(home), LC_ALL="C")
    up_to_date(env)
    want = install_local(scratch, env)
    copy_rules(scratch, env)
    work = fixture(scratch)
    for blocked in ("nested/first", "first", "empty"):
        help_failure(scratch, env, work, blocked)
    compression(scratch, env, work)
    empty_compression(scratch, env)
    permissions(scratch, env, work, "installscript", "script")
    permissions(scratch, env, work, "installtranslation", "data/translation")
    relative_stage(scratch, env, work, want)
    if want:
        dll_local(scratch, env, want)
finally:
    writable(scratch)
    shutil.rmtree(scratch)
