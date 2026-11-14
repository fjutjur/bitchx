#!/bin/sh
# Requires a configured source tree. Production $sort() and $numsort()
# from functions.c, included by the fixture, with splitw() and the
# allocator from ircaux.c, built with the run's sanitizer flags (see
# test_sasl.sh).  The client itself is normally not instrumented, so a
# script cannot see qsort() given a null array; this can, but only where
# the flags make such a call stop the program, so the test is skipped
# where a canary built with the same flags is not stopped.  Run on its
# own, the script probes for the sanitizers itself.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
bx_sanitizers "$build"
flags="${CFLAGS:--O1 -g -fno-omit-frame-pointer} $BX_SAN_CFLAGS $BX_SAN_GLOBALS_OFF"
bx_need_null_qsort_check "$build" $flags
${CC:-cc} $flags -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} $flags -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/sort_words.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/sort_words"
# A UBSan report must stop the fixture, also when run outside run.sh.
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$build/sort_words"
