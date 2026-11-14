#!/bin/sh
# Requires a configured source tree. The production $numsort() comparator
# from functions.c, included by the fixture, with splitw() and unsplitw()
# from ircaux.c, linked without the rest of the client.  run.sh passes its
# sanitizer flags in CFLAGS (see test_sasl.sh); run alone without CFLAGS,
# this probes for ASan and UBSan as run.sh does.  The order checks mean
# something either way; only UBSan reports a signed overflow, so the
# first line shows the flags the build was given.  It does not verify
# what they instrument.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
if [ -z "${CFLAGS:-}" ]; then
    bx_sanitizers "$build"
    CFLAGS="-O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer $BX_SAN_GLOBALS_OFF"
fi
echo "numsort_order: compiler flags: $CFLAGS"
${CC:-cc} $CFLAGS -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} $CFLAGS -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/numsort_order.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/numsort_order"
# A UBSan report must fail the run whatever options the caller set: the
# last setting of an option wins.
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1}
UBSAN_OPTIONS=${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1
export ASAN_OPTIONS UBSAN_OPTIONS
bx_timeout 120 "$build/numsort_order"
