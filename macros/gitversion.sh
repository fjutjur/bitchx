#!/bin/sh
#
# gitversion.sh TAG [SRCDIR [release]] -- the version suffix from git:
# "-FJUTJUR-x.y.z[-N-gHASH]" ("release": tag only), else "-N-gHASH" after TAG.

test $# -gt 0 || exit

tag="$1"

if test $# -gt 1; then
	cd "$2" || exit
fi

release_re='^FJUTJUR-[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*'
# git archive expands the marker.  A snapshot between releases must
# never claim the last release.  Check the whole file, including its
# newline, before putting its contents into Makefiles or C strings.
if test ! -d .git && test ! -f .git; then
	file=macros/archive-version
	if test -f "$file" && IFS= read -r desc < "$file" &&
	   printf '%s\n' "$desc" | LC_ALL=C grep -Eq "$release_re\$" &&
	   printf '%s\n' "$desc" | cmp -s - "$file"; then
		printf '%s\n' "-$desc"
	fi
	exit
fi

# Only this source tree's own repository: also a git worktree (where .git is
# a file), but not a repository that merely contains an unpacked tarball.
top=`git rev-parse --show-toplevel 2>/dev/null` || exit
test "$top" = "`pwd -P`" || exit

# The result goes into Makefiles and C strings unquoted: accept only
# FJUTJUR-x.y.z, optionally followed by -N-gHEX.  Anything else (a tag
# named FJUTJUR-`cmd`, say) is ignored and upstream's form is used.
if desc=`git describe --match 'FJUTJUR-[0-9]*' 2>/dev/null` &&
   echo "$desc" | grep -Eq "$release_re(-[0-9]+-g[0-9a-f]+)?\$"; then
	if test "$3" = release; then
		desc=`git describe --abbrev=0 --match 'FJUTJUR-[0-9]*' 2>/dev/null` || exit
		echo "$desc" | grep -Eq "$release_re\$" || exit
	fi
	echo "-$desc"
	exit
fi

test "$3" = release && exit

desc=`git describe --match "$tag" 2>/dev/null` || exit

echo "$desc" | sed -e "s@^$tag@@"
