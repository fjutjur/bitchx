#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_sanitizers "$work"
${CC:-cc} ${CFLAGS:--O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer} \
    -Wall -Wextra -Werror -I"$src/include" \
    "$src/source/private_file.c" "$src/tests/download_file.c" -o "$work/test"
bx_timeout 10 "$work/test"
