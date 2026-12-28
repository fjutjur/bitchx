"""Platform differences shared by the Python fixtures.  Standard library only."""
import errno
import locale
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


# These scripts still use assert. They import compat (sometimes through
# network_regression) before consuming argv or starting a client. Restart
# just these entry points with assertions enabled, including when -O came
# from the environment. New checks should use unittest or require().
if not __debug__ and sys.argv:
    script = Path(sys.argv[0]).resolve()
    if script.parent == Path(__file__).resolve().parent and script.name in {
        "ban_masks.py", "display_c1.py", "first_connect_delay.py",
        "install_rules.py", "no_server.py",
    }:
        env = os.environ.copy()
        env.pop("PYTHONOPTIMIZE", None)
        os.execve(sys.executable, [sys.executable, *sys.argv], env)


def require(condition, message=None):
    """Check a fixture expectation even when Python runs with -O."""
    if not condition:
        raise AssertionError(message)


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
    """CPU time a process has used so far.  Where Linux keeps scheduler
    statistics, the time it was ready to run but waited for a processor
    counts too: a client in a busy loop then shows as one however many
    tests run beside it."""
    sched = Path(f"/proc/{pid}/schedstat")
    if sched.exists():
        running, waiting = sched.read_text().split()[:2]
        if int(running):
            return (int(running) + int(waiting)) / 1e9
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


def acknowledge(sock):
    """Have the system acknowledge what was just received at once.  It may
    otherwise wait 40 ms, and the client's next line is held back until
    then.  Linux only, and to be repeated after each recv()."""
    if hasattr(socket, "TCP_QUICKACK"):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        except OSError:
            pass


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


def makefile_vars(path):
    """The plain NAME = value assignments of a configured Makefile, with
    $(NAME) and ${NAME} references to each other expanded."""
    names = {}
    for line in Path(path).read_text().splitlines():
        match = re.match(r"([A-Za-z_]+)\s*=\s*(.*)$", line)
        if match:
            names.setdefault(match.group(1), match.group(2).strip())
    reference = re.compile(r"\$[({]([A-Za-z_]+)[)}]")
    for name, value in names.items():
        for _ in range(20):
            value, count = reference.subn(lambda m: names.get(m.group(1), ""), value)
            if not count:
                break
        names[name] = value
    return names


def long_bits(binary):
    """Width in bits of C long in the client binary.

    An ELF client says so in its header: ELF32 (i386, x32, 32-bit ARM)
    has a 32-bit long, ELF64 a 64-bit one.  For any other client a probe
    is compiled as the build tree (BX_BUILD_DIR, else the tree the client
    lies in) compiles the client's sources: with CC, CPPFLAGS, CFLAGS and
    HARDEN_CFLAGS from source/Makefile, in that directory.  It compiles
    only where long has the size tried; nothing is linked or run.  The
    answer is as good as those flags: a flag the build passes some other
    way is not seen.  Where there is no Makefile, the compiler cannot be
    started or builds neither probe, this interpreter's long is used and
    a NOTE says so.
    """
    with open(binary, "rb") as handle:
        head = handle.read(5)
    if head[:4] == b"\x7fELF" and head[4] in (1, 2):
        return 32 * head[4]
    build = Path(os.environ.get("BX_BUILD_DIR") or Path(binary).resolve().parent.parent)
    makefile = build / "source" / "Makefile"
    if makefile.is_file():
        names = makefile_vars(makefile)
        cc = shlex.split(names.get("CC", "cc"))
        for flags in ("CPPFLAGS", "CFLAGS", "HARDEN_CFLAGS"):
            cc += shlex.split(names.get(flags, ""))
        reason = f"the compiler of {makefile} built no probe"
        with tempfile.TemporaryDirectory(prefix="bitchx-long-") as work:
            probe = Path(work) / "probe.c"
            for size in (4, 8):
                probe.write_text(f"typedef char probe[sizeof(long) == {size} ? 1 : -1];\n")
                try:
                    built = subprocess.run(cc + ["-c", str(probe), "-o", str(probe.with_suffix(".o"))],
                                           cwd=makefile.parent, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except OSError as exc:
                    reason = f"the compiler of {makefile} cannot be started ({exc})"
                    break
                if built.returncode == 0:
                    return 8 * size
    else:
        reason = f"no {makefile}"
    bits = struct.calcsize("l") * 8
    report("NOTE", f"{binary} is not ELF and {reason}: "
                   f"assuming this interpreter's {bits}-bit long")
    return bits


def client_preload(binary, library, previous=None):
    """Keep the client's ASan runtime ahead of the test interposer."""
    parts = [str(library)]
    if shutil.which("ldd"):
        linked = subprocess.run(["ldd", binary], check=True, capture_output=True,
                                text=True).stdout
        for line in linked.splitlines():
            name, _, path = line.partition("=>")
            if "libasan.so" in name and path.strip().startswith("/"):
                parts.insert(0, path.split()[0])
                break
    if previous:
        parts.append(previous)
    return ":".join(parts)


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


def adopt_orphans():
    """Make this process the parent of descendants whose own parent ends,
    also of those in another session.  Linux only; False elsewhere.  A
    Linux system where it fails is an error: tests would leave clients
    running."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        failed = ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
    except (ImportError, OSError, AttributeError) as exc:
        failed = exc
    if failed:
        sys.exit("compat.py: cannot take over the processes a test leaves behind "
                 f"(prctl through Python's ctypes: {failed})")
    return True


def child_pids():
    """Direct children of this process, from Linux /proc."""
    found = []
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                # Bytes: a name cut at 15 bytes need not be valid UTF-8.
                fields = Path(f"/proc/{entry}/stat").read_bytes().rsplit(b")", 1)[1].split()
            except OSError:
                continue
            if int(fields[1]) == os.getpid():
                found.append(int(entry))
    return found


def run_with_timeout(seconds, argv):
    """Stand-in for timeout(1): exit status of argv, or 124 after a timeout.

    The command gets its own process group.  Whatever is left of the group
    is killed when the command ends, times out or this wrapper gets a
    signal.  On Linux that includes descendants that moved to a group or
    session of their own; elsewhere those are not reached.
    """
    stopped = []
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, lambda received, frame: stopped.append(received))
    adopted = adopt_orphans()
    try:
        proc = subprocess.Popen(argv, start_new_session=True)
    except OSError as exc:
        print(f"{argv[0]}: {exc}", file=sys.stderr)
        return 127

    def signal_group(signum):
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError):
            pass

    end = time.monotonic() + seconds
    while proc.poll() is None and not stopped and time.monotonic() < end:
        time.sleep(0.02)
    status = proc.poll()
    if status is None:
        signal_group(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    signal_group(signal.SIGKILL)
    proc.wait()
    # Killing one can hand its children to this process: until none is left.
    while adopted:
        children = child_pids()
        if not children:
            break
        for pid in children:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass
    if status is None:
        return 128 + stopped[0] if stopped else 124
    return status if status >= 0 else 128 - status


def system_ports():
    """First and last port of the range the system assigns by itself."""
    try:
        first, last = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        return int(first), int(last)
    except (OSError, ValueError):
        return 32768, 65535      # covers the usual ranges elsewhere


def counts_waiting():
    """Whether cpu_seconds() includes the time spent waiting to run."""
    try:
        return int(Path("/proc/self/schedstat").read_text().split()[0]) > 0
    except (OSError, ValueError, IndexError):
        return False


def default_jobs():
    """Tests to run at once.  More than one only where they cannot disturb
    each other: Linux, with enough ports above 32767 that the system does
    not assign by itself and this user may bind, and with busy loops seen
    on a busy machine."""
    if not (sys.platform.startswith("linux") and counts_waiting()
            and Path("/proc/net/tcp").exists()):
        return 1
    usable = 0
    for port in high_ports():
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except PermissionError:
                continue
            except OSError:
                pass    # in use just now, perhaps by another suite's probe
            usable += 1
        if usable == 4000:
            break
    else:
        return 1
    return min(12, 3 * (os.cpu_count() or 1))


def high_ports():
    """Ports above 32767 that the system does not assign by itself and
    that need no privilege to bind."""
    first, last = system_ports()
    try:
        low = int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text())
    except (OSError, ValueError):
        low = 1024
    low = max(low, 32768)
    return [*range(low, first), *range(max(last + 1, low), 65536)]


PORT_SETS = 256


def claim_ports():
    """Claim one of the sets own_port() takes its ports from.  Returns its
    number and a socket bound to its first port: as long as that is open
    no other test, of another suite or user either, gets the same set.
    Where there are such ports and this user may bind them, waits for a
    set while all are taken.  Elsewhere returns 0 and None."""
    ports = high_ports()[:PORT_SETS]
    end = time.monotonic() + 60
    while True:
        taken = False
        for number in random.sample(range(len(ports)), len(ports)):
            claim = socket.socket()
            try:
                claim.bind(("127.0.0.1", ports[number]))
                return number, claim
            except OSError as exc:
                claim.close()
                taken = taken or exc.errno == errno.EADDRINUSE
        if not taken:
            return 0, None
        if time.monotonic() > end:
            sys.exit("compat.py: all sets of test ports are taken; are other suites running?")
        time.sleep(0.2)


def own_port(high=False):
    """A free loopback port for a test that closes a port and needs it to
    stay unused, or binds it again.

    It lies outside the range the system assigns by itself, in a set of
    ports claimed for this test by run_jobs.py, or here when the test runs
    by itself.  With high, the port is above 32767, to have the top bit of
    a 16-bit field set.  Where no such port can be bound, one from the
    system's range is used; default_jobs() is 1 there.
    """
    if own_port.set is None:
        if "BX_TEST_PORTS" in os.environ:
            own_port.set = int(os.environ["BX_TEST_PORTS"])
        else:
            own_port.set, own_port.claim = claim_ports()
    ports = high_ports()
    if not high and len(ports) < 4000:
        ports = list(range(10000, system_ports()[0])) or ports
    ports = ports[own_port.set::PORT_SETS]
    for port in ports[own_port.used:] + ports[:own_port.used]:
        own_port.used = (own_port.used + 1) % len(ports)
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    while True:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        if port > 32767 or not high:
            return port


own_port.set = own_port.claim = None
own_port.used = 0


def listens_on(pid, port):
    """Whether the client still listens on a loopback port.  On Linux this
    asks for its own sockets, as another test may have been given the port
    since; elsewhere a connection attempt decides."""
    if not Path("/proc/net/tcp").exists():
        try:
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
        except ConnectionRefusedError:
            return False
        return True
    held = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            held.add(os.readlink(fd))
        except OSError:
            pass
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        if Path(table).exists():
            for line in Path(table).read_text().splitlines()[1:]:
                fields = line.split()
                if (fields[3] == "0A" and int(fields[1].rsplit(":", 1)[1], 16) == port
                        and f"socket:[{fields[9]}]" in held):
                    return True
    return False


if __name__ == "__main__":
    if sys.argv[1:] == ["default-jobs"]:
        print(default_jobs())
        sys.exit(0)
    if len(sys.argv) >= 4 and sys.argv[1] == "timeout":
        sys.exit(run_with_timeout(float(sys.argv[2]), sys.argv[3:]))
    if len(sys.argv) == 3 and sys.argv[1] == "preload-libs":
        found = preload_libs(sys.argv[2])
        if found is None:
            sys.exit(77)
        print(" ".join(found))
        sys.exit(0)
    sys.exit("usage: compat.py default-jobs | timeout SECONDS COMMAND... | preload-libs WORKDIR")
