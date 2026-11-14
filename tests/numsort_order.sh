#!/bin/sh
# Requires a configured source tree. The production $numsort() comparator
# from functions.c, included by the fixture, with splitw() and unsplitw()
# from ircaux.c, linked without the rest of the client and built with the
# run's sanitizer flags (see test_sasl.sh).
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/numsort_order.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/numsort_order"
bx_timeout 120 "$build/numsort_order"
