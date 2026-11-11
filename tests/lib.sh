# Shared helpers for the regression scripts.  Source this file; POSIX sh only.
#
# A script that cannot run on this platform exits with status 77 after
# printing a line starting with "SKIP:".  run.sh reports such scripts as
# skipped and does not count them as failures.

bx_skip() {
    printf 'SKIP: %s\n' "$*"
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
        python3 -c '
import subprocess, sys
try:
    status = subprocess.call(sys.argv[2:], timeout=float(sys.argv[1]))
except subprocess.TimeoutExpired:
    status = 124
sys.exit(status if status >= 0 else 128 - status)' "$@"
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

# bx_sanitizers WORKDIR
# Set and export BX_SAN_CFLAGS to the sanitizer flags this compiler and
# platform support: ASan with UBSan, UBSan alone, or nothing.  A value
# already in the environment (run.sh probes once for all scripts) is kept.
# BX_SAN_GLOBALS_OFF is the compiler's spelling of "do not instrument
# globals", which the fixtures that link a single client object need.
bx_sanitizers() {
    if [ "${BX_SAN_CFLAGS+set}" = set ]; then
        : "${BX_SAN_GLOBALS_OFF=}"
        return 0
    fi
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
        echo 'NOTE: no usable ASan/UBSan here; fixtures are built without sanitizers.' >&2
    elif [ "$BX_SAN_CFLAGS" != -fsanitize=address,undefined ]; then
        echo "NOTE: no usable ASan here; fixtures are built with $BX_SAN_CFLAGS only." >&2
    fi
    export BX_SAN_CFLAGS BX_SAN_GLOBALS_OFF
}

# bx_need_gc_sections WORKDIR
# Several fixtures link one object of the client and rely on the linker to
# discard the functions whose callees are not linked in.  Skip where the
# linker has no --gc-sections (Mach-O ld).
bx_need_gc_sections() {
    bx_probe "$1" -ffunction-sections -fdata-sections -Wl,--gc-sections ||
        bx_skip 'the linker does not support --gc-sections'
}

# bx_utf8_locale
# Print the name of a UTF-8 locale the C library accepts.  C.UTF-8 is not
# available everywhere (older glibc, macOS).
bx_utf8_locale() {
    for bx_locale in C.UTF-8 en_US.UTF-8; do
        if [ "$(LC_ALL=$bx_locale locale charmap 2>/dev/null)" = UTF-8 ]; then
            printf '%s\n' "$bx_locale"
            return 0
        fi
    done
    return 1
}
