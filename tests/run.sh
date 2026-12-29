#!/bin/sh
# Configured/built tree required. Every client fixture uses temporary settings
# and an explicit loopback server (or -N for disconnected connect tests;
# no_server names its loopback server with /SERVER).
#
# The suite runs at low priority.  Where a systemd user session is usable it
# also runs in a scope capped at two CPUs and 2G of memory; elsewhere only
# nice(1) applies.  BX_TEST_CAP=nice skips systemd-run, BX_TEST_CAP=none runs
# with neither.
#
# The client defaults to source/BitchX in the build tree.  The build tree is
# BX_BUILD_DIR if set, else the tree a given client lies in, else the source
# tree; its include/defs.h decides which tests apply.  BX_TEST_STRICT=1
# turns any skipped test or reduced sanitizer coverage into a failure.
#
# BX_TEST_JOBS is the number of tests run at once: by default three for each
# processor, at most 12.  Most tests wait rather than compute.  The default
# is 1 where tests could disturb each other, see default_jobs() in compat.py.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "${1:-}" != --scoped ]; then
    cap=${BX_TEST_CAP:-auto}
    case $cap in
    auto)
        # systemd-run can be installed and still unusable: no user manager
        # (containers, CI), or a cgroup setup without these controllers.
        if command -v systemd-run >/dev/null 2>&1 &&
           systemd-run --user --scope -p CPUQuota=200% -p MemoryMax=2G \
               true >/dev/null 2>&1; then
            cap=systemd
        else
            cap=nice
        fi ;;
    nice|none) ;;
    *)
        echo "BX_TEST_CAP must be auto, nice or none, not '$cap'." >&2
        exit 2 ;;
    esac
    case $cap in
    systemd)
        exec systemd-run --user --scope -p CPUQuota=200% -p MemoryMax=2G \
            nice -n 19 sh "$src/tests/run.sh" --scoped "$@" ;;
    nice)
        exec nice -n 19 sh "$src/tests/run.sh" --scoped "$@" ;;
    none)
        exec sh "$src/tests/run.sh" --scoped "$@" ;;
    esac
fi
shift
client=${1:-}
case $client in
''|/*) ;;
*) client=$(pwd)/$client ;;
esac
build=${BX_BUILD_DIR:-}
if [ -z "$build" ] && [ -n "$client" ]; then
    # A client at <tree>/source/<name> was configured in <tree>.
    guess=$(CDPATH= cd -- "$(dirname -- "$client")/.." 2>/dev/null && pwd) || guess=
    if [ -n "$guess" ] && [ -f "$guess/include/defs.h" ]; then
        build=$guess
    fi
fi
build=${build:-$src}
build=$(CDPATH= cd -- "$build" && pwd)
client=${client:-$build/source/BitchX}
cd "$src"
test -x "$client" && test -f "$build/include/defs.h" || {
    echo "Configure and build BitchX before running the suite ($client, $build/include/defs.h)." >&2
    exit 1
}
if [ "$build" != "$src" ] && [ -f include/defs.h ]; then
    # Sources include "defs.h" from their own directory first, so the
    # fixtures would be compiled with this file, not the build tree's.
    echo "Both $src and $build are configured; run 'make distclean' in the source tree." >&2
    exit 1
fi
export BX_BUILD_DIR="$build"
defs=$build/include/defs.h
command -v python3 >/dev/null 2>&1 &&
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || {
    echo 'The suite needs python3, version 3.8 or later.' >&2
    exit 1
}
command -v openssl >/dev/null 2>&1 || {
    echo 'The suite needs the openssl command to make test certificates.' >&2
    exit 1
}
jobs=${BX_TEST_JOBS:-$(python3 tests/compat.py default-jobs)}
case $jobs in
*[!0-9]*|0*)
    echo "BX_TEST_JOBS must be a positive number, not '$jobs'." >&2
    exit 2 ;;
esac
. tests/lib.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
runner=
# End the tests that are running, then this script, whichever got the signal.
stop() {
    trap '' HUP INT TERM
    if [ -n "$runner" ]; then
        kill -TERM "$runner" 2>/dev/null || :
        wait "$runner" || :
    fi
    exit "$1"
}
trap 'stop 129' HUP
trap 'stop 130' INT
trap 'stop 143' TERM
# Historical process-exit allocations are outside this suite's scope. All
# other sanitizer failures must abort, including recoverable UBSan reports.
BX_TEST_REPORT=$work/report
: > "$BX_TEST_REPORT"
export BX_TEST_REPORT
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1
export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
# Instrument standalone fixtures too, including the SASL dispatch harness,
# with the sanitizers this compiler and platform provide.  Leaving globals
# uninstrumented allows unused client dispatch tables to be discarded.
bx_sanitizers "$work"
export CFLAGS="-O1 -g $BX_SAN_CFLAGS -fno-omit-frame-pointer $BX_SAN_GLOBALS_OFF"
export TEST_CFLAGS="$CFLAGS"
# The tests are listed here and run by run_jobs.py at the end, BX_TEST_JOBS
# at a time.  A script that cannot run on this platform says why and exits 77.
list=$work/list
: > "$list"
run() {
    { printf '%s\0' any "$@"; printf '\0'; } >> "$list"
}
# run_cases run|run_long SCRIPT [OPTION...]
# Each case is a test of its own, by the names the script lists.
run_cases() {
    how=$1
    script=$2
    shift 2
    cases=$(python3 "tests/$script" "$client" "$@" --list)
    [ -n "$cases" ]
    for case in $cases; do
        "$how" python3 "tests/$script" "$client" "$case" "$@"
    done
}
# For the scripts that take longest while they mostly wait: started first,
# they leave the processors to the others, which fill the time beside them.
run_long() {
    { printf '%s\0' long "$@"; printf '\0'; } >> "$list"
}
# For a script that must have the machine to itself: it holds the client to
# a time limit, needs a port to stay unused, or compares listings of the
# build tree.
# The other tests that measure time allow for a busy machine.
run_alone() {
    { printf '%s\0' alone "$@"; printf '\0'; } >> "$list"
}
run_long python3 tests/job_runner.py
for test in wavplay private_file download_file display-boundaries test_sasl checkpass ltoa help_show translation_table splitw glob_directory uzfopen_fd numsort_order sort_words; do
    run sh "tests/$test.sh"
done
run_long sh tests/socks_io.sh
run python3 tests/network_regression.py "$client"
run python3 tests/channel_state_duplicates.py "$client"
run python3 tests/server_hook_identity.py "$client"
run python3 tests/server_high_fd.py "$client"
run sh tests/resolver_bounds.sh
run sh tests/resolver_resend.sh
run sh tests/chelp_index.sh
# The reader of /proc/net/if_inet6 exists in IPv6 builds only.
if grep -q '^#define IPV6 1' "$defs"; then
    run sh tests/proc_net_addresses.sh
fi
run python3 tests/exec_write_hook.py "$client"
run python3 tests/exec_args.py "$client"
run python3 tests/botlink_args.py "$client"
run sh tests/format_table.sh
run python3 tests/format_args.py "$client"
run python3 tests/translation_name.py "$client"
run python3 tests/old_settings.py "$client"
run python3 tests/expando_width.py "$client"
run python3 tests/status_width.py "$client"
run python3 tests/expando_quote.py "$client"
run python3 tests/struct_read.py "$client"
run python3 tests/window_levels.py "$client"
run python3 tests/alist_resize_bounds.py "$client"
run python3 tests/word_functions.py "$client"
run python3 tests/next_arg_empty_quote.py "$client"
run python3 tests/xlink_auth.py "$client"
run python3 tests/userlist_iter_bounds.py "$client"
run python3 tests/userhost_ignore.py "$client"
run python3 tests/who_parse_cleanup.py "$client"
run python3 tests/cset_teardown.py "$client"
run python3 tests/cluster_masks.py "$client"
run python3 tests/ban_masks.py "$client"
run python3 tests/help_pager.py "$client"
run python3 tests/purge_cache.py "$client"
run python3 tests/dumb_eof.py "$client"
run python3 tests/script_loops.py "$client"
run python3 tests/semicolon_space.py "$client"
run python3 tests/local_stack.py "$client"
run python3 tests/no_server.py "$client"
run python3 tests/unregistered_nick.py "$client"
run python3 tests/first_connect_delay.py "$client"
run python3 tests/uniq_stack.py "$client"
run python3 tests/glob_stack.py "$client"
run python3 tests/script_stack_bounds.py "$client"
# The configure result is a conditional macro in defs.h, so ask the C
# preprocessor whether this build actually enables the path. SOCKS builds
# deliberately skip these nonblocking fixtures.
macros=$(${CC:-cc} -I"$build/include" -Iinclude -dM -E -include defs.h -x c /dev/null)
# The built-in SOCKS client must be honoured whichever address family the
# build can connect to.
if printf '%s\n' "$macros" | grep -q '^#define IPV6'; then
    run python3 tests/socks_proxy.py "$client" --stall skip --ipv6
else
    run python3 tests/socks_proxy.py "$client" --stall skip
fi
run_alone python3 tests/socks_proxy.py "$client" --stall only
if printf '%s\n' "$macros" | grep -q '^#define NON_BLOCKING_CONNECTS'; then
    run sh tests/nonblocking.sh
    if grep -q '^#define HAVE_LIBSSL 1' "$defs"; then
        run_cases run nonblocking_runtime.py
    else
        run_cases run nonblocking_runtime.py --without-ssl
    fi
fi
run python3 tests/classic_scripts_cp437.py "$client"
# Only IPv6 builds resolve a server name to more than one address.
if printf '%s\n' "$macros" | grep -q '^#define IPV6'; then
    run_alone sh tests/connect_fallback.sh
    fallback_mode=
    if ! printf '%s\n' "$macros" | grep -q '^#define NON_BLOCKING_CONNECTS'; then
        fallback_mode=--blocking
    fi
    if grep -q '^#define HAVE_LIBSSL 1' "$defs"; then
        run_alone python3 tests/connect_fallback.py "$client" $fallback_mode
    else
        run_alone python3 tests/connect_fallback.py "$client" --without-ssl $fallback_mode
    fi
fi
run python3 tests/checkpass_ctcp.py "$client"
run python3 tests/pass_change.py "$client"
run python3 tests/timer_update.py "$client"
if grep -q "^#define WANT_TCL 1" "$defs"; then
    run python3 tests/load_path.py "$client" --tcl
    run python3 tests/tcl_timer.py "$client"
    run python3 tests/tcl_ircii.py "$client"
else
    run python3 tests/load_path.py "$client"
fi
run python3 tests/reload_passwords.py "$client"
run python3 tests/timer_callback_args.py "$client"
run python3 tests/dcc_downloads.py "$client"
run sh tests/dcc_receive_integrity.sh "$client"
run python3 tests/dcc_erase_hook.py "$client"
run_cases run dcc_chat.py
run python3 tests/remote_consent.py "$client"
run_cases run_long dcc_send_stall.py
if printf '%s\n' "$macros" | grep -q '^#define IPV6'; then
    run python3 tests/dcc_offer_address.py "$client" --ipv6
else
    run python3 tests/dcc_offer_address.py "$client"
fi
run python3 tests/ftp_control_family.py "$client"
run python3 tests/native_display.py "$client"
run python3 tests/dumb_output.py "$client"
run python3 tests/xterm_title.py "$client"
run python3 tests/status_format_bounds.py "$client"
run python3 tests/display_c1.py "$client" utf-8
run python3 tests/display_c1.py "$client" c
run python3 tests/detach_removed.py "$client"
run sh tests/configure_options.sh
run_alone python3 tests/install_rules.py "$client"
if printf '%s\n' "$macros" | grep -q '^#define IPV6'; then
    run python3 tests/bind_address.py "$client" --ipv6
else
    run python3 tests/bind_address.py "$client"
fi
# Test the transport policy in both configurations, including refusal when
# SSL support is absent. Do not contact configured or compiled-in networks.
if grep -q '^#define HAVE_LIBSSL 1' "$defs"; then
    for test in test_tls_pins test_tls_policy; do
        run sh "tests/$test.sh"
    done
    run python3 tests/test_tls_connections.py "$client"
    run python3 tests/test_tls_pending.py "$client"
    run python3 tests/test_sasl_login.py "$client"
else
    run python3 tests/test_tls_connections.py "$client" --without-ssl
fi
status=0
# A signal before the runner's pid is known waits until it is.
signalled=
trap 'signalled=129' HUP
trap 'signalled=130' INT
trap 'signalled=143' TERM
python3 tests/run_jobs.py "$jobs" 240 "$work" < "$list" &
runner=$!
trap 'stop 129' HUP
trap 'stop 130' INT
trap 'stop 143' TERM
[ -z "$signalled" ] || stop "$signalled"
wait "$runner" || status=$?
runner=
# Skipped scripts, skipped cases and reduced checks, repeated where they
# cannot be missed.
# grep exits with 1 when it counts none and with more when it cannot read.
reduced=$(grep -c . "$BX_TEST_REPORT") || [ $? -eq 1 ] || {
    echo "The list of skipped tests cannot be read; the result is not known." >&2
    exit 1
}
if [ "$reduced" -gt 0 ]; then
    printf '\n%s skipped or reduced item(s) in this run:\n' "$reduced"
    sed 's/^/  /' "$BX_TEST_REPORT"
fi
if [ "$status" -ne 0 ]; then
    exit "$status"
fi
if [ "$reduced" -gt 0 ]; then
    if [ "${BX_TEST_STRICT:-0}" = 1 ]; then
        printf '\nBX_TEST_STRICT=1: treating the above as a failure.\n' >&2
        exit 1
    fi
    printf '\nAll regression tests that could run here passed (%s skipped or reduced).\n' "$reduced"
else
    printf '\nAll configured regression tests passed.\n'
fi
