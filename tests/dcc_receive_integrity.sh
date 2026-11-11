#!/bin/sh
# Run beside the integrated network_regression.py fixture, in the test sandbox.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
client=$(realpath -- "${1:-$src/source/BitchX}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
"${CC:-cc}" -O1 -g -Wall -shared -fPIC "$src/tests/dcc_write_fault.c" -ldl -o "$work/write-fault.so"
# ASan's runtime must precede the write interceptor for instrumented clients.
asan=$(ldd "$client" | sed -n 's/.*libasan[^ ]* => \([^ ]*\).*/\1/p')
BX_TEST_PRELOAD="${asan:+$asan:}$work/write-fault.so"
export BX_TEST_PRELOAD
PYTHONPATH="$src/tests" python3 "$src/tests/dcc_receive_integrity.py" "$client"
# The FTP retrieve path stores to a local file through the same interceptor.
PYTHONPATH="$src/tests" python3 "$src/tests/ftp_get_integrity.py" "$client"
# A DCC CHAT line the socket refuses must be reported, not shown as sent.
PYTHONPATH="$src/tests" python3 "$src/tests/dcc_chat_write.py" "$client"
