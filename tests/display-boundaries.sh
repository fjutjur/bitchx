#!/bin/sh
# Run after ./configure; requires a compiler with ASan/UBSan and ELF gc-sections.
set -eu
cd "$(dirname "$0")/.."
test -f include/defs.h || { echo 'Run ./configure first' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cc=${CC:-cc}
"$cc" -Iinclude -DHAVE_CONFIG_H '-DWSERV_PATH="wserv"' -O1 -g \
    -fsanitize=address,undefined -ffunction-sections -fdata-sections \
    -c source/screen.c -o "$work/screen.o"
"$cc" -Iinclude -O1 -g -fsanitize=address,undefined \
    -c source/utf8.c -o "$work/utf8.o"
"$cc" -Iinclude -DHAVE_CONFIG_H -O1 -g -fsanitize=address,undefined \
    -Wl,--gc-sections tests/display-boundaries.c "$work/screen.o" "$work/utf8.o" -o "$work/display"
LC_ALL=C.UTF-8 ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 "$work/display"
