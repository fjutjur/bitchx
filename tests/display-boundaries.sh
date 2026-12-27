#!/bin/sh
# Run after ./configure; requires a linker with --gc-sections.  Built with
# ASan/UBSan where the compiler and platform have them.
set -eu
cd "$(dirname "$0")/.."
. tests/lib.sh
test -f "$bx_build_dir/include/defs.h" || { echo 'Run ./configure first' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
bx_need_gc_sections "$work"
bx_sanitizers "$work"
utf8=$(bx_utf8_locale)
cc=${CC:-cc}
san=$BX_SAN_CFLAGS
$cc -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H '-DWSERV_PATH="wserv"' -O1 -g \
    $san -ffunction-sections -fdata-sections \
    -c source/screen.c -o "$work/screen.o"
$cc -I"$bx_build_dir/include" -Iinclude -O1 -g $san \
    -c source/utf8.c -o "$work/utf8.o"
$cc -I"$bx_build_dir/include" -Iinclude -DHAVE_CONFIG_H -O1 -g $san \
    -Wl,--gc-sections tests/display-boundaries.c "$work/screen.o" "$work/utf8.o" -o "$work/display"
LC_ALL=$utf8 ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$work/display"
