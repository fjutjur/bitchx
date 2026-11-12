#!/bin/sh
# Requires a configured source tree.  The over-reads this guards against are
# only visible with the sanitizer CFLAGS that tests/run.sh sets.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -Wall -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    -ffunction-sections -fdata-sections "$src/tests/resolver_bounds.c" \
    -Wl,--gc-sections -o "$build/resolver_bounds"
bx_timeout 20 "$build/resolver_bounds"
