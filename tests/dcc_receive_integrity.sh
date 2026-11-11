#!/bin/sh
# Run beside the integrated network_regression.py fixture, in the test sandbox.
# Injects write faults with an LD_PRELOAD interposer, so it needs an ELF
# platform whose dynamic linker honours LD_PRELOAD.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
client=${1:-$src/source/BitchX}
case $client in
/*) ;;
*) client=$(pwd)/$client ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
. "$src/tests/lib.sh"
case $(uname -s) in
Darwin) bx_skip 'write faults are injected with LD_PRELOAD, which macOS lacks' ;;
esac
# dlsym() lives in libdl on older glibc and in libc elsewhere.
${CC:-cc} -O1 -g -Wall -shared -fPIC "$src/tests/dcc_write_fault.c" -ldl -o "$work/write-fault.so" 2>/dev/null ||
    ${CC:-cc} -O1 -g -Wall -shared -fPIC "$src/tests/dcc_write_fault.c" -o "$work/write-fault.so" ||
    bx_skip 'cannot build the LD_PRELOAD write interposer'
# ASan's runtime must precede the write interceptor for instrumented clients.
asan=
if command -v ldd >/dev/null 2>&1; then
    asan=$(ldd "$client" | sed -n 's/.*libasan[^ ]* => \([^ ]*\).*/\1/p')
fi
BX_TEST_PRELOAD="${asan:+$asan:}$work/write-fault.so"
export BX_TEST_PRELOAD
PYTHONPATH="$src/tests" python3 "$src/tests/dcc_receive_integrity.py" "$client"
