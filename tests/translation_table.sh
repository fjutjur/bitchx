#!/bin/sh
# Requires a configured source tree. Production set_translation() from
# translat.c, included by the fixture and built with the run's sanitizer
# flags (see test_sasl.sh), so that a write past the loader's buffer is
# reported.  It loads a copy of every table in data/translation.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/translation_table.c" -Wl,--gc-sections -o "$build/translation_table"
mkdir "$build/tables"
cp "$src"/data/translation/* "$build/tables/"
cd "$src/data/translation"
"$build/translation_table" "$build/tables" *
