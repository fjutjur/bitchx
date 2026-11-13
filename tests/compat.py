"""Platform differences shared by the Python fixtures.  Standard library only."""
import locale
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys


def utf8_locale():
    """Name of a UTF-8 locale the C library accepts; C.UTF-8 is not universal."""
    saved = locale.setlocale(locale.LC_CTYPE)
    try:
        for name in ("C.UTF-8", "en_US.UTF-8"):
            try:
                locale.setlocale(locale.LC_CTYPE, name)
            except locale.Error:
                continue
            if locale.nl_langinfo(locale.CODESET).upper().replace("-", "") == "UTF8":
                return name
    finally:
        locale.setlocale(locale.LC_CTYPE, saved)
    raise SystemExit("no UTF-8 locale (C.UTF-8 or en_US.UTF-8) is installed")


def cpu_seconds(pid):
    """User plus system CPU time used so far by a process."""
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        # The comm field may contain spaces; fields after ')' begin at 3.
        fields = stat.read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    # No Linux procfs: ps prints [[dd-]hh:]mm:ss[.cc] (seconds may use ',').
    text = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], check=True,
                          stdout=subprocess.PIPE).stdout.decode().strip()
    days, _, clock = text.rpartition("-")
    seconds = 0.0
    for part in clock.replace(",", ".").split(":"):
        seconds = seconds * 60 + float(part)
    return seconds + 86400 * int(days or 0)


def resident_kb(pid):
    """Resident set size of a process in kilobytes."""
    status = Path(f"/proc/{pid}/status")
    if status.exists():
        for line in status.read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], check=True,
                              stdout=subprocess.PIPE).stdout.decode().strip())


def report(kind, text):
    """Print a SKIP or NOTE line and record it for run.sh's closing summary."""
    line = f"{kind}: {Path(sys.argv[0]).name}: {text}"
    print(line, flush=True)
    log = os.environ.get("BX_TEST_REPORT")
    if log:
        with open(log, "a") as handle:
            handle.write(line + "\n")


def compiler():
    return shlex.split(os.environ.get("CC", "cc"))


def preload_libs(workdir):
    """Linker arguments for an LD_PRELOAD interposer that calls dlsym().

    Returns None where the platform cannot interpose that way.  The answer
    comes from a trivial interposer, never from the fixture under test: once
    this returns a list, the real interposer must compile.  A compiler that
    cannot build an empty program is an error, not a missing capability.
    """
    work = Path(workdir)
    main, shim = work / "bx-preload-main.c", work / "bx-preload-shim.c"
    exe, lib = work / "bx-preload-main", work / "bx-preload-shim.so"
    main.write_text("#include <unistd.h>\nint main(void) { return getpid() < 0; }\n")
    shim.write_text(
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <unistd.h>\n"
        "pid_t getpid(void)\n{\n"
        "\tpid_t (*real)(void) = (pid_t (*)(void))dlsym(RTLD_NEXT, \"getpid\");\n"
        "\tif (write(1, \"bx-preload\\n\", 11) != 11)\n\t\treturn -1;\n"
        "\treturn real();\n}\n")
    subprocess.run(compiler() + [str(main), "-o", str(exe)], check=True)
    if sys.platform == "darwin":
        return None
    for libs in (["-ldl"], []):
        built = subprocess.run(compiler() + ["-shared", "-fPIC", str(shim), "-o", str(lib)] + libs,
                               stderr=subprocess.DEVNULL)
        if built.returncode:
            continue
        ran = subprocess.run([str(exe)], env=dict(os.environ, LD_PRELOAD=str(lib)),
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if ran.returncode == 0 and b"bx-preload" in ran.stdout:
            return libs
    return None


def run_with_timeout(seconds, argv):
    """Stand-in for timeout(1): exit status of argv, or 124 after a timeout.

    The command gets its own process group so that a timeout, or a signal
    sent to this wrapper, reaches its descendants as well.
    """
    try:
        proc = subprocess.Popen(argv, start_new_session=True)
    except OSError as exc:
        print(f"{argv[0]}: {exc}", file=sys.stderr)
        return 127

    def signal_group(signum):
        try:
            os.killpg(proc.pid, signum)
        except ProcessLookupError:
            pass

    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda received, frame: signal_group(received))
    try:
        status = proc.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        signal_group(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        # Also ends descendants that outlived or ignored SIGTERM.
        signal_group(signal.SIGKILL)
        proc.wait()
        return 124
    return status if status >= 0 else 128 - status


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "timeout":
        sys.exit(run_with_timeout(float(sys.argv[2]), sys.argv[3:]))
    if len(sys.argv) == 3 and sys.argv[1] == "preload-libs":
        found = preload_libs(sys.argv[2])
        if found is None:
            sys.exit(77)
        print(" ".join(found))
        sys.exit(0)
    sys.exit("usage: compat.py timeout SECONDS COMMAND... | preload-libs WORKDIR")
