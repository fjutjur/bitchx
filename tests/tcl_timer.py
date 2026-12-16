#!/usr/bin/env python3
"""Check Tcl timer formatting without waiting for a timer to fire."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="bx-timer-") as tmp:
    home = Path(tmp)
    # Use a duration beyond UINT_MAX seconds on LP64 systems.
    (home / "timer.tcl").write_text("""
set minutes [expr {$tcl_platform(wordSize) >= 8 ? 100000000 : 10}]
set id [timer $minutes check_timer]
lassign [lindex [timers] 0] remaining command ref
set f [open result w]
puts $f [list $minutes $remaining $command $id $ref]
close $f
""")
    p = subprocess.run([binary, "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                       env=dict(HOME=tmp, TERM="xterm", PATH=os.environ["PATH"]), cwd=home,
                       input=b"/tcl -file ./timer.tcl\n/quit\n", timeout=15, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    minutes, remaining, command, timer, ref = (home / "result").read_text().split()
    if not (0 <= int(minutes) * 60 - int(remaining) <= 16 and
            command == "check_timer" and timer == ref and ref.startswith("timer")):
        raise AssertionError((minutes, remaining, command, timer, ref))
print("PASS Tcl timer duration and reference")
