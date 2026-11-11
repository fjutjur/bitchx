#!/bin/sh
# Requires a configured source tree. Production parser and base64 encoder,
# isolated from network/UI through the client's existing function table.
# GCC sanitizer run: CFLAGS="-g -fsanitize=address,undefined --param asan-globals=0"
# asan-globals=0 lets the linker discard the unrelated protocol dispatch table;
# stack/heap instrumentation and UBSan remain enabled.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/test_sasl.c" "$build/ircaux.o" -Wl,--gc-sections -o "$build/sasl"
"$build/sasl"
