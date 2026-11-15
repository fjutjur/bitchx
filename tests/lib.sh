# Shared helpers for the regression scripts.  Source this file; POSIX sh only.
#
# The sourcing script either sets src to the top of the source tree or has
# changed into it.  BX_BUILD_DIR names the configured build tree when that
# is a different directory; its include/defs.h is the one to compile with.
#
# A script that cannot run on this platform exits with status 77 after
# printing a line starting with "SKIP:".  run.sh reports such scripts as
# skipped and does not count them as failures.  A skip is only for a
# capability the platform lacks, established by a probe that does not
# involve the fixture: once the probe passes, every later step must succeed.

bx_tests_dir=${src:-.}/tests
bx_build_dir=${BX_BUILD_DIR:-${src:-.}}

# bx_report KIND TEXT
# Print a SKIP or NOTE line and record it for run.sh's closing summary.
bx_report() {
    bx_line="$1: $(basename -- "$0"): $2"
    printf '%s\n' "$bx_line"
    if [ -n "${BX_TEST_REPORT:-}" ]; then
        printf '%s\n' "$bx_line" >> "$BX_TEST_REPORT"
    fi
}

bx_skip() {
    bx_report SKIP "$*"
    exit 77
}

# bx_timeout SECONDS COMMAND [ARG...]
# timeout(1) is not in POSIX and is missing on some systems (macOS without
# coreutils).  Python is required by the suite anyway, so it is the fallback.
bx_timeout() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$@"
    elif command -v gtimeout >/dev/null 2>&1; then
        gtimeout "$@"
    else
        python3 "$bx_tests_dir/compat.py" timeout "$@"
    fi
}

# bx_probe WORKDIR FLAGS...
# True if the compiler builds, links and runs an empty program with FLAGS.
bx_probe() {
    bx_probe_dir=$1
    shift
    printf 'int main(void) { return 0; }\n' > "$bx_probe_dir/bx-probe.c"
    ${CC:-cc} "$@" "$bx_probe_dir/bx-probe.c" -o "$bx_probe_dir/bx-probe" \
        >/dev/null 2>&1 && "$bx_probe_dir/bx-probe" >/dev/null 2>&1
}

# bx_need_cc WORKDIR
# A compiler that cannot build an empty program is an error.  Checked before
# any capability probe, so that a broken compiler is never taken for a
# missing capability.
bx_need_cc() {
    bx_probe "$1" || {
        echo "The C compiler '${CC:-cc}' cannot build and run an empty program." >&2
        exit 1
    }
}

# bx_sanitizers WORKDIR
# Set and export BX_SAN_CFLAGS to the sanitizer flags this compiler and
# platform support: ASan with UBSan, UBSan alone, or nothing.  A value
# already in the environment is kept: run.sh probes once for all scripts,
# and a value set by hand replaces the probe.  Either way, anything less
# than ASan with UBSan is reported once per run.
# BX_SAN_GLOBALS_OFF is the compiler's spelling of "do not instrument
# globals", which the fixtures that link a single client object need.
bx_sanitizers() {
    if [ "${BX_SAN_CFLAGS+set}" = set ]; then
        : "${BX_SAN_GLOBALS_OFF=}"
        # BX_SAN_REPORTED names the report file of the run that already
        # reported this value: run.sh's own result, seen by its scripts.
        # A value from anywhere else, an empty one included, is reported.
        if [ -z "${BX_TEST_REPORT:-}" ] ||
           [ "${BX_SAN_REPORTED:-}" != "$BX_TEST_REPORT" ]; then
            if [ "$BX_SAN_CFLAGS" != -fsanitize=address,undefined ]; then
                bx_report NOTE "BX_SAN_CFLAGS='$BX_SAN_CFLAGS' from the environment: C fixtures are not built with -fsanitize=address,undefined"
            fi
            BX_SAN_REPORTED=${BX_TEST_REPORT:-}
            export BX_SAN_CFLAGS BX_SAN_GLOBALS_OFF BX_SAN_REPORTED
        fi
        return 0
    fi
    bx_need_cc "$1"
    BX_SAN_CFLAGS=
    BX_SAN_GLOBALS_OFF=
    if bx_probe "$1" -fsanitize=address,undefined; then
        BX_SAN_CFLAGS=-fsanitize=address,undefined
        if ${CC:-cc} --version 2>/dev/null | grep -qi clang; then
            BX_SAN_GLOBALS_OFF='-mllvm -asan-globals=0'
        else
            BX_SAN_GLOBALS_OFF='--param asan-globals=0'
        fi
        bx_probe "$1" $BX_SAN_CFLAGS $BX_SAN_GLOBALS_OFF || BX_SAN_GLOBALS_OFF=
    elif bx_probe "$1" -fsanitize=undefined; then
        BX_SAN_CFLAGS=-fsanitize=undefined
    fi
    if [ -z "$BX_SAN_CFLAGS" ]; then
        bx_report NOTE 'no usable ASan or UBSan; C fixtures are built without sanitizers'
    elif [ "$BX_SAN_CFLAGS" != -fsanitize=address,undefined ]; then
        bx_report NOTE "no usable ASan; C fixtures are built with $BX_SAN_CFLAGS only"
    fi
    BX_SAN_REPORTED=${BX_TEST_REPORT:-}
    export BX_SAN_CFLAGS BX_SAN_GLOBALS_OFF BX_SAN_REPORTED
}

# bx_need_gc_sections WORKDIR
# Several fixtures link one object of the client and rely on the linker to
# discard the functions whose callees are not linked in.  Skip where the
# linker has no --gc-sections (Mach-O ld).
bx_need_gc_sections() {
    bx_need_cc "$1"
    bx_probe "$1" -ffunction-sections -fdata-sections -Wl,--gc-sections ||
        bx_skip 'the linker does not support --gc-sections'
}

# bx_utf8_locale
# Print the name of a UTF-8 locale the C library accepts.  C.UTF-8 is not
# available everywhere (older glibc, macOS).  The suite requires one.
bx_utf8_locale() {
    for bx_locale in C.UTF-8 en_US.UTF-8; do
        if [ "$(LC_ALL=$bx_locale locale charmap 2>/dev/null)" = UTF-8 ]; then
            printf '%s\n' "$bx_locale"
            return 0
        fi
    done
    echo 'No UTF-8 locale (C.UTF-8 or en_US.UTF-8) is installed.' >&2
    return 1
}

# bx_null_qsort_stopped WORKDIR FLAGS...
# A fixture that tests for a null array passed to qsort() is only useful
# where that call is stopped.  Build a program with FLAGS that passes
# qsort() a null base and a count of 0, run it with UBSan's halt_on_error,
# and return true if a sanitizer report stops it, false if it runs to the
# end.  The flags are judged by what they do, not by their text: a later
# -fno-sanitize= can switch off what an earlier -fsanitize= switched on.
bx_null_qsort_stopped() {
    bx_canary_dir=$1
    shift
    cat > "$bx_canary_dir/bx-null-qsort.c" <<'EOF'
#include <stdlib.h>

static int cmp(const void *a, const void *b)
{
	return (a > b) - (a < b);
}

int main(int argc, char **argv)
{
	char *volatile base = NULL;

	qsort(base, (size_t)(argc - 1), 1, cmp);
	return argv[0] == NULL;
}
EOF
    ${CC:-cc} "$@" "$bx_canary_dir/bx-null-qsort.c" -o "$bx_canary_dir/bx-null-qsort" || {
        echo "The C compiler '${CC:-cc}' cannot build a program with: $*" >&2
        exit 1
    }
    if ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1 \
        "$bx_canary_dir/bx-null-qsort" 2> "$bx_canary_dir/bx-null-qsort.err"; then
        return 1
    fi
    grep -q 'runtime error' "$bx_canary_dir/bx-null-qsort.err" || {
        echo 'The null qsort() canary stopped without a sanitizer report:' >&2
        cat "$bx_canary_dir/bx-null-qsort.err" >&2
        exit 1
    }
}

# bx_need_null_qsort_check WORKDIR FLAGS...
# Skip the whole script unless bx_null_qsort_stopped.
bx_need_null_qsort_check() {
    bx_null_qsort_stopped "$@" ||
        bx_skip 'this build cannot detect a null qsort() base (no UBSan report for it)'
}
