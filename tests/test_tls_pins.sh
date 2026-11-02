#!/bin/sh
# Run from any directory; CC and CFLAGS may select sanitizer instrumentation.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
${CC:-cc} ${CFLAGS:-} -DTLS_UNIT_TEST -I"$src/include" \
    "$src/tests/test_tls_pins.c" "$src/source/tls.c" -o "$build/test_tls_pins"
"$build/test_tls_pins"
