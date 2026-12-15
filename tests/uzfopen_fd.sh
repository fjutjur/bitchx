#!/bin/sh
# Requires a configured source tree. Production uzfopen() from ircaux.c,
# linked without the rest of the client (see test_sasl.sh for the
# sanitizer flags).  pipe(), fork() and fdopen() are wrapped with the
# linker's --wrap to inject failures.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
wrap='-Wl,--wrap=pipe -Wl,--wrap=fork -Wl,--wrap=fdopen'
bx_probe "$build" $wrap || bx_skip 'the linker does not support --wrap'
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    -c "$src/source/ircaux.c" -o "$build/ircaux.o"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/uzfopen_fd.c" "$build/ircaux.o" "$src/source/compat.c" -Wl,--gc-sections $wrap -o "$build/uzfopen_fd"
# The fixture's files live in $build/data, so the trap removes them too.
mkdir "$build/data"
bx_timeout 60 "$build/uzfopen_fd" "$build/data"
