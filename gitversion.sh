#!/bin/sh
#
# gitversion.sh TAG [SRCDIR [release]] -- the version suffix from git.
#
# fjutjur: the fork's releases are annotated tags FJUTJUR-x.y.z.  At such a
# tag this prints "-FJUTJUR-1.0.0", after it "-FJUTJUR-1.0.0-3-gabc1234";
# with "release" only the tag part, "-FJUTJUR-1.0.0" (the version shown to
# others).  Without a fork tag it prints what upstream did, "-N-gHASH" after
# the upstream tag TAG, and nothing for "release".

test $# -gt 0 || exit

tag="$1"

if test $# -gt 1; then
	cd "$2" || exit
fi

# Only this source tree's own repository: also a git worktree (where .git is
# a file), but not a repository that merely contains an unpacked tarball.
top=`git rev-parse --show-toplevel 2>/dev/null` || exit
test "$top" = "`pwd -P`" || exit

# The result goes into Makefiles and C strings unquoted: accept only
# FJUTJUR-x.y.z, optionally followed by -N-gHEX.  Anything else (a tag
# named FJUTJUR-`cmd`, say) is ignored and upstream's form is used.
release_re='^FJUTJUR-[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*'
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
