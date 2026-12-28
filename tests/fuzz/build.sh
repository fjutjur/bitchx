#!/bin/sh
# Build the fuzz targets in DIR (default: fuzz-build).  Needs clang with
# its libFuzzer runtime and GNU objcopy.  See tests/fuzz/README.
#
#   sh tests/fuzz/build.sh [DIR]
#
# FUZZ_BUILD_JOBS sets the number of compilers run at once.  Otherwise it is
# what MAKEFLAGS says, or one for each CPU.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
dir=${1:-$src/fuzz-build}
CC=${CC:-clang}
export CC
if [ -f "$src/include/defs.h" ]; then
    # The sources would include this file and not the one in DIR.
    echo "$src is configured; run 'make distclean' there first." >&2
    exit 1
fi
mkdir -p "$dir"
dir=$(CDPATH= cd -- "$dir" && pwd)
cd "$dir"

san='-fsanitize=address,undefined -fno-sanitize-recover=undefined'
flags="-g -O1 -fno-omit-frame-pointer $san"
if [ ! -f include/defs.h ]; then
    # ASan does not see what glibc's strlcpy() and strlcat() write, so the
    # client's own copies are built instead.
    ac_cv_func_strlcpy=no ac_cv_func_strlcat=no \
    CFLAGS="$flags -fsanitize=fuzzer-no-link" LDFLAGS="$san" \
        sh "$src/configure" --with-ssl --disable-hardening >configure.log 2>&1 || {
        tail -n 20 configure.log >&2
        exit 1
    }
fi
case ${FUZZ_BUILD_JOBS:-}/${MAKEFLAGS:-} in
/*-j*|/*--jobs*) jobs= ;;
*) jobs=-j${FUZZ_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)} ;;
esac
# file_parsers writes translation tables in its temporary HOME.
make $jobs TRANSLATION_PATH='~/.BitchX' BitchX >build.log 2>&1 || {
    tail -n 40 build.log >&2
    exit 1
}

# The client's main() becomes a function the harness can call.
rm -rf objects
mkdir objects
for object in source/*.o; do
    case $object in
    source/wserv.o) ;;
    *) cp "$object" objects/ ;;
    esac
done
objcopy --redefine-sym main=bitchx_main objects/irc.o
libs=$(sed -n 's/^LIBS = //p' source/Makefile)

# Nothing may leave the process; see the __wrap_ functions in client.c.
# This also replaces libFuzzer's own calls.  sleep() is left alone for that
# reason: a libFuzzer thread waits with it, and in the client only /SLEEP
# and the end of /EXEC processes use it, which no input reaches.
wrap=
for name in connect getpeername sendto recv fsync gethostbyname gethostbyaddr \
    getaddrinfo getnameinfo fork alarm time BX_set_input_prompt BX_add_timer; do
    wrap="$wrap -Wl,--wrap=$name"
done
targets='server_line text_clean dcc_offer channel_sync status_format file_parsers'
for target in $targets; do
    $CC $flags -fsanitize=fuzzer -Wall -fno-strict-aliasing -DHAVE_CONFIG_H -D_GNU_SOURCE \
        -I"$dir/include" -I"$src/include" \
        "$src/tests/fuzz/$target.c" "$src/tests/fuzz/client.c" objects/*.o \
        $wrap $libs -o "$target"
done
echo "Built $targets in $dir."
