#!/bin/sh
# Run from a configured source tree; no IRC network or installed files touched.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cc=${CC:-cc}
flags=${TEST_CFLAGS:--O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer}
# shellcheck disable=SC2086
$cc $flags -Iinclude tests/reattach_test.c source/reattach.c -o "$work/frame"
"$work/frame"
# shellcheck disable=SC2086
$cc $flags -Iinclude -ffunction-sections -fdata-sections \
    tests/reattach_cookie_test.c source/reattach.c -Wl,--gc-sections -o "$work/cookie"
"$work/cookie"
