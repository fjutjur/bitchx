#!/bin/sh
# Requires a configured source tree. Production read_file() from chelp.c,
# included by the fixture, with the allocator from ircaux.c, built with
# the run's sanitizer flags (see test_sasl.sh).  The client itself is
# normally not instrumented, so a script cannot see qsort() given a null
# array; this can, but only with UBSan, so the test is skipped where the
# compiler has none.  Run on its own, the script probes for the
# sanitizers itself.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
# /CHELP and $help() exist only with WANT_CHELP, set in include/config.h.
${CC:-cc} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -dM -E -include irc.h -x c /dev/null \
    > "$build/macros"
grep -q '^#define WANT_CHELP ' "$build/macros" || bx_skip 'WANT_CHELP is off in include/config.h'
bx_sanitizers "$build"
case " $BX_SAN_CFLAGS " in
*-fsanitize=*undefined*) ;;
*) bx_skip 'no UBSan: a null array passed to qsort() would go unseen' ;;
esac
san="$BX_SAN_CFLAGS $BX_SAN_GLOBALS_OFF"
${CC:-cc} ${CFLAGS:--O1 -g -fno-omit-frame-pointer} $san -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:--O1 -g -fno-omit-frame-pointer} $san -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/chelp_index.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/chelp_index"
# A UBSan report must stop the fixture, also when run outside run.sh.
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    "$build/chelp_index" "$build/help"
