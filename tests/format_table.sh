#!/bin/sh
# A valid indirect call must compile and a mismatched one must fail.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
bx_need_cc "$build"

compile() {
    ${CC:-cc} -Wformat -Werror=format -DHAVE_CONFIG_H \
        -I"$bx_build_dir/include" -I"$src/include" -c "$build/test.c" -o "$build/test.o" "$@"
}

cat > "$build/test.c" <<'END'
#include <stdio.h>
void test(void) { printf("%d", VALUE); }
END
if ! compile -DVALUE=42 >/dev/null 2>&1 || compile '-DVALUE="wrong"' >/dev/null 2>&1; then
    bx_skip 'compiler does not reject mismatched printf arguments'
fi

cat > "$build/test.c" <<'END'
#include "irc.h"
#include "output.h"
#define MAIN_SOURCE
#include "modval.h"
void test(void) { put_it("%d", VALUE); }
END
compile -DVALUE=42
if compile '-DVALUE="wrong"' >"$build/log" 2>&1; then
    echo 'put_it accepted a string for %d' >&2
    exit 1
fi
echo 'indirect format argument checks: PASS'
