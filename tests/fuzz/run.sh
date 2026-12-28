#!/bin/sh
# Run the targets built by build.sh, all at the same time.
#
#   sh tests/fuzz/run.sh [DIR [SECONDS [TARGETS]]]
#
# TARGETS is a list in one argument, such as "server_line text_clean"; it
# can also be set as FUZZ_TARGETS.  All of them run by default.
#
# New inputs that reach new code are kept in DIR/corpus.  An input that
# crashes or hangs a target is left in DIR/crashes, and the run fails.
# SECONDS 0 only replays the inputs already known.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
dir=${1:-$src/fuzz-build}
seconds=${2:-60}
targets=${3:-${FUZZ_TARGETS:-server_line text_clean dcc_offer channel_sync status_format file_parsers}}
case $seconds in
''|*[!0-9]*) echo 'SECONDS must be a number.' >&2; exit 2 ;;
esac
dir=$(CDPATH= cd -- "$dir" && pwd)
for target in $targets; do
    if [ ! -d "$src/tests/fuzz/corpus/$target" ] || [ ! -x "$dir/$target" ]; then
        echo "There is no target $target in $dir." >&2
        exit 2
    fi
done
mkdir -p "$dir/crashes"

# -max_total_time=0 would mean no limit.
if [ "$seconds" -eq 0 ]; then
    limit=-runs=0
else
    limit=-max_total_time=$seconds
fi
export ASAN_OPTIONS=detect_leaks=0
export UBSAN_OPTIONS=print_stacktrace=1

pids=
trap 'kill $pids 2>/dev/null || :' HUP INT TERM
for target in $targets; do
    mkdir -p "$dir/corpus/$target"
    "$dir/$target" "$limit" -timeout=20 -rss_limit_mb=2048 -max_len=4096 -len_control=20 \
        -print_final_stats=1 -dict="$src/tests/fuzz/irc.dict" \
        -artifact_prefix="$dir/crashes/$target-" \
        "$dir/corpus/$target" "$src/tests/fuzz/corpus/$target" \
        >"$dir/$target.log" 2>&1 &
    pids="$pids $!"
done

failed=0
for target in $targets; do
    set -- $pids
    pid=$1
    shift
    pids=$*
    if wait "$pid"; then
        echo "$target: passed, $(sed -n 's/^stat::number_of_executed_units: *//p' "$dir/$target.log") inputs"
    else
        failed=1
        echo "$target: FAILED"
        grep -v '^#[0-9]*[[:space:]]*\(NEW\|REDUCE\|pulse\|INITED\|READ\)' "$dir/$target.log" | tail -n 80
    fi
done
exit "$failed"
