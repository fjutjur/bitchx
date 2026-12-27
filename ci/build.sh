#!/bin/sh
# Configure and build the tree the warning baseline is checked against.
# Extra arguments go to configure (CI sets a temporary install prefix).
# Writes build.log in the tree root. Does not run the tests.
#
#   CC=gcc   sh ci/build.sh
#   CC=clang sh ci/build.sh
#
# CFLAGS are the default -g -O2 -Wall, plus -Wextra, plus flags that only
# change how diagnostics are printed. None of those change the binary.
# -Wextra is not added to a normal ./configure build; it is on here so
# -Wsign-compare is part of the baseline instead of staying invisible.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

CC=${CC:-gcc}
export CC
export LC_ALL=C
export LANG=C

diag="-Wall -Wextra -fdiagnostics-color=never -fmessage-length=0 -fdiagnostics-show-option -fno-diagnostics-show-line-numbers"
case $(basename "$CC") in
clang*)
	# Clang spells the caret switch differently, and can print absolute
	# paths. GCC 13 has neither of those spellings; relative paths from
	# source/ are resolved by ci/warning_baseline.py.
	diag="$diag -fno-caret-diagnostics -fdiagnostics-absolute-paths"
	;;
*)
	diag="$diag -fno-diagnostics-show-caret"
	;;
esac
export CFLAGS="-g -O2 $diag"

sh ./configure --with-ssl "$@"

jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
case $jobs in
''|0|*[!0-9]*) jobs=1 ;;
esac

# --output-sync keeps one compile's diagnostics from being spliced into
# another's. A parallel build without it can glue two warning lines into
# one, and the baseline check then cannot tell a new warning from a torn one.
# `if ! make` leaves $? as 0 in the then-branch, so the status is taken
# from the else of a plain if.
if make -j"$jobs" --output-sync=target >build.log 2>&1; then
	:
else
	status=$?
	cat build.log >&2
	exit "$status"
fi
