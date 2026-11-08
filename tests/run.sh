#!/bin/sh
# Configured/built tree required. Every client fixture uses temporary settings
# and an explicit loopback server (or -N for a disconnected reattach test).
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${1:-}" != --scoped ]; then
    exec systemd-run --user --scope -p CPUQuota=200% -p MemoryMax=2G \
        nice -n 19 sh "$src/tests/run.sh" --scoped "$@"
fi
shift
cd "$src"
client=${1:-"$src/source/BitchX"}
helper=${2:-"$src/source/scr-bx"}
test -x "$client" && test -x "$helper" && test -f include/defs.h || {
    echo 'Configure and build BitchX and scr-bx before running the suite.' >&2
    exit 1
}
# Historical process-exit allocations are outside this suite's scope. All
# other sanitizer failures must abort, including recoverable UBSan reports.
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
# Instrument standalone fixtures too, including the SASL dispatch harness.
# GCC asan-globals=0 allows unused client dispatch tables to be discarded.
export CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer --param asan-globals=0"
export TEST_CFLAGS="$CFLAGS"
run() { printf '\nRunning %s\n' "$*"; timeout 240 "$@"; }
for test in private_file download_file display-boundaries identd-request reattach test_sasl; do
    run sh "tests/$test.sh"
done
run python3 tests/network_regression.py "$client"
run python3 tests/server_hook_identity.py "$client"
# The configure result is a conditional macro in defs.h, so ask the C
# preprocessor whether this build actually enables the path. SOCKS builds
# deliberately skip these nonblocking fixtures.
macros=$("${CC:-cc}" -Iinclude -dM -E -include defs.h -x c /dev/null)
if printf '%s\n' "$macros" | grep -q '^#define NON_BLOCKING_CONNECTS'; then
    run sh tests/nonblocking.sh
    if grep -q '^#define HAVE_LIBSSL 1' include/defs.h; then
        run python3 tests/nonblocking_runtime.py "$client"
    else
        run python3 tests/nonblocking_runtime.py "$client" --without-ssl
    fi
fi
run python3 tests/dcc_downloads.py "$client"
run sh tests/dcc_receive_integrity.sh "$client"
run python3 tests/dcc_erase_hook.py "$client"
run python3 tests/native_display.py "$client"
run python3 tests/reattach_integration.py "$client" "$helper" --check-retry
# Test the transport policy in both configurations, including refusal when
# SSL support is absent. Do not contact configured or compiled-in networks.
if grep -q '^#define HAVE_LIBSSL 1' include/defs.h; then
    for test in test_tls_pins test_tls_policy; do
        run sh "tests/$test.sh"
    done
    run python3 tests/test_tls_connections.py "$client"
    run python3 tests/test_tls_pending.py "$client"
else
    run python3 tests/test_tls_connections.py "$client" --without-ssl
fi
printf '\nAll configured regression tests passed.\n'
