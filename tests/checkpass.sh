#!/bin/sh
# Requires a configured source tree. Production checkpass() and cryptit()
# from ircaux.c, linked without the rest of the client (see test_sasl.sh
# for the sanitizer flags). Their crypt() calls go to the fixture.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -Dcrypt=test_crypt -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/checkpass.c" "$build/ircaux.o" -Wl,--gc-sections -lcrypt -o "$build/checkpass"
"$build/checkpass"
