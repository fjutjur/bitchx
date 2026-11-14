#!/bin/sh
# Requires a configured source tree. Production splitw(), word_count() and
# new_next_arg() from ircaux.c, linked without the rest of the client (see
# test_sasl.sh for the sanitizer flags).
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/splitw.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/splitw"
bx_timeout 60 "$build/splitw"
