#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. tests/lib.sh
test -f "$bx_build_dir/include/defs.h" || { echo 'Run ./configure first' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
bx_need_gc_sections "$work"
flags=${TEST_CFLAGS:-${CFLAGS:-}}
# Exercise the generated header's ordering. Defining SOCKS on the compiler
# command line would hide a conditional that appears before #define SOCKS.
sed 's/^#undef NBLOCK_POSIX$/#define NBLOCK_POSIX 1/' include/defs.h.in > "$work/plain.h"
sed -e 's/^#undef NBLOCK_POSIX$/#define NBLOCK_POSIX 1/' \
    -e 's/^#undef SOCKS$/#define SOCKS 1/' include/defs.h.in > "$work/socks.h"
${CC:-cc} -dM -E -x c "$work/plain.h" > "$work/plain.macros"
${CC:-cc} -dM -E -x c "$work/socks.h" > "$work/socks.macros"
grep -q '^#define NON_BLOCKING_CONNECTS' "$work/plain.macros"
if grep -q '^#define NON_BLOCKING_CONNECTS' "$work/socks.macros"; then
    echo 'SOCKS template unexpectedly enables nonblocking connects' >&2
    exit 1
fi
${CC:-cc} $flags -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H -ffunction-sections -fdata-sections \
    -c source/network.c -o "$work/network.o"
${CC:-cc} $flags -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H -Wl,--gc-sections \
    tests/nonblocking.c "$work/network.o" -o "$work/test"
bx_timeout 5 "$work/test"
