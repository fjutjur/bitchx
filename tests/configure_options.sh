#!/bin/sh
# configure keeps PREFIX/man as the manual directory, says so in --help and
# honours an explicit --mandir even where it is spelled like Autoconf's own
# default.  It takes a cached answer about the time headers, and defines
# _ALL_SOURCE for AIX before the checks that depend on it.
# Configures a copy in a temporary directory; nothing is built.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM

fail() {
	echo "$1" >&2
	exit 1
}

mkdir "$work/src" "$work/one" "$work/two"
(cd "$src" && tar -cf - configure macros source/irc.c \
	$(find . -name '*.in' -type f ! -path './.*')) | (cd "$work/src" && tar -xf -)

sh "$work/src/configure" --help > "$work/help"
grep -q -e '--mandir=DIR .*\[PREFIX/man\]' "$work/help" ||
	fail "--help does not give PREFIX/man as the default of --mandir"

# The suite's sanitizer flags have no place in these checks.
unset CFLAGS CPPFLAGS LDFLAGS LIBS CONFIG_SITE
cc=${CC:-cc}

configure() {
	dir=$1
	shift
	(cd "$work/$dir" && env "$@" > log 2>&1) || {
		cat "$work/$dir/log" >&2
		fail "configure failed"
	}
}
mandir() {
	sed -n 's/^mandir = //p' "$work/$1/Makefile"
}

configure one CC="$cc" ac_cv_header_time=no \
	sh ../src/configure --datarootdir=/opt/files
got=$(mandir one)
[ "$got" = '${prefix}/man' ] || fail "default mandir is '$got'"
if grep -q '^#define TIME_WITH_SYS_TIME' "$work/one/include/defs.h"; then
	fail "TIME_WITH_SYS_TIME is defined against the cached answer"
fi
if grep -q '^# *define _ALL_SOURCE' "$work/one/include/defs.h"; then
	fail "_ALL_SOURCE is defined on a system that is not AIX"
fi

configure two CC="$cc -D_AIX" \
	sh ../src/configure --datarootdir=/opt/files '--mandir=${datarootdir}/man'
got=$(mandir two)
[ "$got" = '${datarootdir}/man' ] || fail "explicit mandir became '$got'"
grep -q '^#define TIME_WITH_SYS_TIME 1' "$work/two/include/defs.h" ||
	fail "TIME_WITH_SYS_TIME is not defined"
grep -q '^# *define _ALL_SOURCE 1' "$work/two/include/defs.h" ||
	fail "_ALL_SOURCE is not defined for AIX"
# The checks see the definition too.
sed -n '/checking for getpwnam in -lsun/,/result:/p' "$work/two/config.log" |
	grep -q '^| #define _ALL_SOURCE 1' ||
	fail "the checks after the AIX one do not see _ALL_SOURCE"
echo 'PASS manual directory, time headers and AIX in configure'
