#!/bin/sh
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" \
    "$src/source/glob.c" "$src/tests/glob_directory.c" -o "$build/check"
mkdir "$build/data"
touch "$build/data/b.bx" "$build/data/a.bx" "$build/data/other" "$build/data/.hidden.bx"
(cd "$build/data" && "$build/check")
