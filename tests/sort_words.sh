#!/bin/sh
# Requires a configured source tree. Production $sort() and $numsort()
# from functions.c, included by the fixture, with splitw() and the
# allocator from ircaux.c, built with the run's sanitizer flags (see
# test_sasl.sh).  The client itself is normally not instrumented, so a
# script cannot see qsort() given a null array; this can.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/sort_words.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/sort_words"
"$build/sort_words"
