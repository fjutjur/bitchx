#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
"${CC:-cc}" ${CFLAGS:--O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer} \
    -Wall -Wextra -Werror -I"$src/include" \
    "$src/source/private_file.c" "$src/tests/private_file.c" -o "$build/test"
timeout 10 "$build/test"
