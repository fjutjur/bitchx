#!/bin/sh
# Requires a tree configured with --enable-ipv6.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
python3 -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1", 0))' 2>/dev/null ||
    bx_skip 'this host has no ::1'
libs=
if bx_probe "$build" -ldl; then
    libs=-ldl
fi
# The resolver shim needs the system <dlfcn.h>, not the one in include/.
${CC:-cc} ${CFLAGS:-} -Wall -c "$src/tests/fake_addresses.c" -o "$build/fake_addresses.o"
${CC:-cc} ${CFLAGS:-} -Wall -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    -ffunction-sections -fdata-sections "$src/tests/connect_fallback.c" \
    "$build/fake_addresses.o" -Wl,--gc-sections $libs -o "$build/connect_fallback"
bx_timeout 60 "$build/connect_fallback"
