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
# Whether LD_PRELOAD interposing works here, and whether dlsym() needs
# -ldl, is settled with a trivial interposer.  The real one must then build.
status=0
libs=$(python3 "$src/tests/compat.py" preload-libs "$work") || status=$?
case $status in
0) ;;
77) bx_skip 'write faults are injected with LD_PRELOAD, which does not work here' ;;
*) exit "$status" ;;
esac
${CC:-cc} -O1 -g -Wall -shared -fPIC "$src/tests/dcc_write_fault.c" $libs -o "$work/write-fault.so"
# ASan's runtime must precede the write interceptor for instrumented clients.
asan=
if command -v ldd >/dev/null 2>&1; then
    asan=$(ldd "$client" | sed -n 's/.*libasan[^ ]* => \([^ ]*\).*/\1/p')
fi
BX_TEST_PRELOAD="${asan:+$asan:}$work/write-fault.so"
export BX_TEST_PRELOAD
PYTHONPATH="$src/tests" python3 "$src/tests/dcc_receive_integrity.py" "$client"
# The FTP retrieve path stores to a local file through the same interceptor.
PYTHONPATH="$src/tests" python3 "$src/tests/ftp_get_integrity.py" "$client"
# A DCC CHAT line the socket refuses must be reported, not shown as sent,
# and close the chat.
PYTHONPATH="$src/tests" python3 "$src/tests/dcc_chat_write.py" "$client"
