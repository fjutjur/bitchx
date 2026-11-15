#!/bin/sh
# Requires a configured source tree. Production read_file() from chelp.c,
# included by the fixture, with the allocator from ircaux.c, built with
# the run's sanitizer flags (see test_sasl.sh).  The client itself is
# normally not instrumented, so a script cannot see qsort() given a null
# array; this can, but only where the flags make such a call stop the
# program.  The fixture always runs, and a failure of any case fails the
# test.  Where a canary built with the same flags is not stopped, a
# passing run is reported as a skip of the empty-index part, the files
# without topics, whose null qsort() would not have been seen; the
# parsing cases need no sanitizer.  Run on its own, the script probes for
# the sanitizers itself.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
# /BHELP and $help() exist only with WANT_CHELP, set in include/config.h.
${CC:-cc} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -dM -E -include irc.h -x c /dev/null \
    > "$build/macros"
grep -q '^#define WANT_CHELP ' "$build/macros" || bx_skip 'WANT_CHELP is off in include/config.h'
bx_sanitizers "$build"
flags="${CFLAGS:--O1 -g -fno-omit-frame-pointer} $BX_SAN_CFLAGS $BX_SAN_GLOBALS_OFF"
qsort_checked=yes
bx_null_qsort_stopped "$build" $flags || qsort_checked=no
${CC:-cc} $flags -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} $flags -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/chelp_index.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/chelp_index"
# The shipped help file, counted the plain way: a topic is a line that is
# not empty and starts with neither a space, # nor -RELATED; a body line
# starts with a space and follows a topic.  Bytes are those of titles,
# body lines and -RELATED text without the line end.
shipped="$src/data/BitchX.help"
counts=$(LC_ALL=C awk '
    { sub(/\r$/, "") }
    $0 == "" || /^#/ { next }
    /^ / { if (t) { n++; b += length($0) } next }
    toupper(substr($0, 1, 8)) == "-RELATED" { if (t) b += length($0) - 8; next }
    { t++; b += length($0) }
    END { print t + 0, n + 0, b + 0 }' "$shipped")
# A UBSan report must stop the fixture, also when run outside run.sh.
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$build/chelp_index" "$build/help" "$shipped" $counts
if [ "$qsort_checked" = no ]; then
    bx_skip 'all cases passed, but this build cannot detect a null qsort() base (no UBSan report for it), so the files without topics are not checked for one'
fi
