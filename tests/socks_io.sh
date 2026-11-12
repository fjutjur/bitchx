#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -Wall -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    -ffunction-sections -fdata-sections "$src/tests/socks_io.c" \
    -Wl,--gc-sections -o "$build/socks_io"
bx_timeout 40 "$build/socks_io"
