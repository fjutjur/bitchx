#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
test -f include/defs.h || { echo 'Run ./configure first' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
flags=${TEST_CFLAGS:-${CFLAGS:-}}
"${CC:-cc}" $flags -Iinclude -DHAVE_CONFIG_H -ffunction-sections -fdata-sections \
    -c source/network.c -o "$work/network.o"
"${CC:-cc}" $flags -Iinclude -DHAVE_CONFIG_H -Wl,--gc-sections \
    tests/nonblocking.c "$work/network.o" -o "$work/test"
timeout 5 "$work/test"
