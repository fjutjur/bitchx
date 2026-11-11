#!/bin/sh
# Requires a configured source tree. Production show_help() from help.c,
# included by the fixture and built with the run's sanitizer flags (see
# test_sasl.sh).  The client itself is normally not instrumented, so
# help_pager.py cannot see a read before the line buffer; this can.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_gc_sections "$build"
${CC:-cc} ${CFLAGS:-} -DHAVE_CONFIG_H -I"$bx_build_dir/include" -I"$src/include" -ffunction-sections -fdata-sections \
    "$src/tests/help_show.c" -Wl,--gc-sections -o "$build/help_show"
"$build/help_show" "$build/nultest"
