#!/bin/sh
# Requires a configured source tree.  The resolver of misc.c, included by
# the fixture, with ircaux.c and compat.c, linked without the rest of the
# client.  The out-of-bounds index is only visible with the sanitizer CFLAGS
# that tests/run.sh sets; run alone without CFLAGS, this probes for them.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
. "$src/tests/lib.sh"
if [ ! -f "$bx_build_dir/include/defs.h" ]; then
    echo "Run ./configure first" >&2
    exit 1
fi
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
bx_need_gc_sections "$build"
if [ -z "${CFLAGS:-}" ]; then
    bx_sanitizers "$build"
    CFLAGS="-O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer $BX_SAN_GLOBALS_OFF"
fi
libs=$(sed -n 's/^LIBS *= *//p' "$bx_build_dir/source/Makefile")
for file in ircaux compat; do
    ${CC:-cc} $CFLAGS -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
        -ffunction-sections -fdata-sections -c "$src/source/$file.c" -o "$build/$file.o"
done
${CC:-cc} $CFLAGS -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    -ffunction-sections -fdata-sections "$src/tests/resolver_resend.c" \
    "$build/ircaux.o" "$build/compat.o" -Wl,--gc-sections $libs -o "$build/resolver_resend"
# A UBSan report must fail the run whatever options the caller set: the
# last setting of an option wins.
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1}
UBSAN_OPTIONS=${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1
export ASAN_OPTIONS UBSAN_OPTIONS
bx_timeout 20 "$build/resolver_resend"
