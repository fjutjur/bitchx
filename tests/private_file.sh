#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_sanitizers "$build"
${CC:-cc} ${CFLAGS:--O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer} \
    -Wall -Wextra -Werror -I"$src/include" \
    "$src/source/private_file.c" "$src/tests/private_file.c" -o "$build/test"
bx_timeout 10 "$build/test"
