#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
"${CC:-cc}" ${CFLAGS:--O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer} \
    -Wall -Wextra -Werror -I"$src/include" \
    "$src/source/private_file.c" "$src/tests/download_file.c" -o "$work/test"
timeout 10 "$work/test"
