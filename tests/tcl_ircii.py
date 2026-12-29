#!/usr/bin/env python3
"""Check the words the Tcl ircii command accepts."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="bx-ircii-") as tmp:
    home = Path(tmp)
    # A script passes a whole command line as one word, or the command and
    # its arguments as separate words.  No word at all is an error.
    (home / "ircii.tcl").write_text("""
set none [catch {ircii} message]
set one [catch {ircii {assign bx_one whole line}}]
set many [catch {ircii assign bx_many separate words}]
set f [open result w]
puts $f [list $none $message $one $many]
close $f
""")
    p = subprocess.run([binary, "-d", "-N", "-A", "-q", "review", "127.0.0.1:1"],
                       env=dict(HOME=tmp, TERM="xterm", PATH=os.environ["PATH"]), cwd=home,
                       input=b"/tcl -file ./ircii.tcl\n"
                             b"/eval echo BX-IRCII [$bx_one] [$bx_many]\n/quit\n",
                       timeout=15, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    result = home / "result"
    if not result.exists():
        raise AssertionError(("the script stopped early", p.stdout[-1500:]))
    if result.read_text() != "1 { command ?arg ...?} 0 0\n":
        raise AssertionError(("return codes", result.read_text()))
    if b"BX-IRCII [whole line] [separate words]" not in p.stdout:
        raise AssertionError(("the commands did not run", p.stdout[-1500:]))
print("PASS Tcl ircii with one word and with several")
