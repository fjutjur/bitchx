#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
if [ ! -f "$bx_build_dir/include/defs.h" ]; then
    echo "Run ./configure first" >&2
    exit 1
fi
bx_sanitizers "$work"
${CC:-cc} ${CFLAGS:--O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer} \
    -Wall -Wextra -Werror -I"$bx_build_dir/include" -I"$src/include" -include defs.h \
    "$src/source/private_file.c" "$src/tests/download_file.c" -o "$work/test"
bx_timeout 10 "$work/test"
