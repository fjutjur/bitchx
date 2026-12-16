#!/usr/bin/env python3
"""Check Tcl command registration and cleanup with the built Blowfish module."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

build = Path(sys.argv[1]).resolve()
suffix = next(line.split("=", 1)[1].strip()
              for line in (build / "dll/Makefile").read_text().splitlines()
              if line.startswith("SHLIB_SUFFIX ="))
plugin = build / "dll/blowfish" / ("blowfish" + suffix)
with tempfile.TemporaryDirectory(prefix="bx-tcl-") as tmp:
    home = Path(tmp)
    (home / "check.tcl").write_text("""
set f [open result a]
puts $f [list [info exists blowfish_version] [llength [info commands encrypt]] [llength [info commands decrypt]]]
close $f
""")
    commands = f"""/loaddll {plugin}
/tcl -file ./check.tcl
/unloaddll blowfish
/tcl -file ./check.tcl
/loaddll {plugin}
/tcl -file ./check.tcl
/listdll
/quit
"""
    p = subprocess.run([build / "source/BitchX", "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                       env=dict(HOME=tmp, TERM="xterm", PATH=os.environ["PATH"]), cwd=home,
                       input=commands.encode(), stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=15, check=True)
    if (home / "result").read_text().splitlines() != ["1 1 1", "0 0 0", "1 1 1"]:
        raise AssertionError(p.stdout[-2000:])
    for name in (b"encrypt", b"decrypt"):
        if p.stdout.lower().count(b"alias\t" + name) != 1:
            raise AssertionError(p.stdout[-2000:])
print("PASS Tcl plugin registration, unload and reload")
