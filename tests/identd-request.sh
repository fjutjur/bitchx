#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
. tests/lib.sh
test -f "$bx_build_dir/include/defs.h" || { echo 'Run ./configure first' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
bx_need_gc_sections "$work"
bx_sanitizers "$work"
cc=${CC:-cc}
san=$BX_SAN_CFLAGS
$cc -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H -DWANT_IDENTD '-DWSERV_PATH="wserv"' -O1 -g \
    $san -ffunction-sections -fdata-sections \
    -c source/server.c -o "$work/server.o"
$cc -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H -O1 -g $san \
    -Wl,--gc-sections tests/identd-request.c "$work/server.o" -o "$work/identd"
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$work/identd"
