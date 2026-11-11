"""Platform differences shared by the Python fixtures.  Standard library only."""
import locale
import os
from pathlib import Path
import subprocess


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
