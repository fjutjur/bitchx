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

# The suite's sanitizer flags have no place in these checks, nor have
# answers from the caller's environment or a site file.
unset CFLAGS CPPFLAGS LDFLAGS LIBS
for name in $(env | sed -n 's/^\([a-z]*_cv_[A-Za-z0-9_]*\)=.*/\1/p'); do
	unset "$name"
done
export CONFIG_SITE=/dev/null
cc=${CC:-cc}

# configure can write temporary files where it is started, even for --help.
(cd "$work" && sh src/configure --help) > "$work/help"
grep -q -e '--mandir=DIR .*\[PREFIX/man\]' "$work/help" ||
	fail "--help does not give PREFIX/man as the default of --mandir"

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

# -U_AIX lets this case stand for another system on AIX too.
configure one CC="$cc -U_AIX" ac_cv_header_time=no \
	sh ../src/configure --datarootdir=/opt/files
got=$(mandir one)
[ "$got" = '${prefix}/man' ] || fail "default mandir is '$got'"
if grep -q '^#define TIME_WITH_SYS_TIME' "$work/one/include/defs.h"; then
	fail "TIME_WITH_SYS_TIME is defined against the cached answer"
fi
if grep -q '^# *define _ALL_SOURCE' "$work/one/include/defs.h"; then
	fail "_ALL_SOURCE is defined on a system that is not AIX"
fi

# configure logs a test program only when it fails.  Renaming getpwnam makes
# the -lsun check fail on every system.
configure two CC="$cc -D_AIX -Dgetpwnam=bx_test_missing_getpwnam" \
	sh ../src/configure --datarootdir=/opt/files '--mandir=${datarootdir}/man'
got=$(mandir two)
[ "$got" = '${datarootdir}/man' ] || fail "explicit mandir became '$got'"
printf '%s\n' '#include <sys/types.h>' '#include <sys/time.h>' '#include <time.h>' \
	'int main(void) { return (struct tm *) 0 != 0; }' > "$work/time.c"
if $cc -c "$work/time.c" -o "$work/time.o" 2>/dev/null; then
	grep -q '^#define TIME_WITH_SYS_TIME 1' "$work/two/include/defs.h" ||
		fail "TIME_WITH_SYS_TIME is not defined"
fi
grep -q '^# *define _ALL_SOURCE 1' "$work/two/include/defs.h" ||
	fail "_ALL_SOURCE is not defined for AIX"
# The checks see the definition too.
sed -n '/checking for getpwnam in -lsun/,/result:/p' "$work/two/config.log" |
	grep -q '^| #define _ALL_SOURCE 1' ||
	fail "the checks after the AIX one do not see _ALL_SOURCE"
echo 'PASS manual directory, time headers and AIX in configure'
