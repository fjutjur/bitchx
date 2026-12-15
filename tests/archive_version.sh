#!/bin/sh
# A private repository supplies the fixture tags. No refs in the source
# repository are used or changed.
set -eu
src=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export HOME="$work" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
cd "$work"
git init -q repo
cd repo
git config user.name Fixture
git config user.email fixture@example.invalid
mkdir macros
cp "$src"/macros/gitversion.sh macros/
# An extracted tarball already has an expanded marker. Recreate the
# template for this new repository, leaving the source tree untouched.
if test -f "$src/.git" || test -d "$src/.git"; then
	cp "$src"/macros/archive-version macros/
else
	printf '%s\n' '$Format:%(describe:match=FJUTJUR-[0-9]*)$' > macros/archive-version
fi
cp "$src"/.gitattributes .
git add .gitattributes macros/gitversion.sh macros/archive-version
git commit -qm base
tag=FJUTJUR-7.8.9

check() {
	for mode in full release; do
		got=$(sh "$1/macros/gitversion.sh" bitchx-1.2.1 "$1" "$mode") || test -z "$2"
		test "$got" = "$2" || {
			echo "$1 ($mode): expected '$2', got '$got'" >&2
			exit 1
		}
	done
}

unpack() {
	git archive --format=tar --prefix="$1/" HEAD > "$work/source.tar"
	tar -xf "$work/source.tar"
}

check . ""
git tag -a "$tag" -m fixture
check . "-$tag"
unpack packaged
check packaged "-$tag"
mv packaged "$work/outside"
check "$work/outside" "-$tag"
git commit --allow-empty -qm later
test "$(sh macros/gitversion.sh bitchx-1.2.1 .)" = "-$(git describe)"
test "$(sh macros/gitversion.sh bitchx-1.2.1 . release)" = "-$tag"
unpack snapshot
check snapshot ""
git tag FJUTJUR-9.9.9
unpack lightweight
check lightweight ""
marker=snapshot/macros/archive-version
for value in "$tag-dirty" FJUTJUR-7x8x9 FJUTJUR-7.8 'FJUTJUR-7.8.9$(false)'; do
	printf '%s\n' "$value" > "$marker"
	check snapshot ""
done
printf '%s\n%s\n' "$tag" other > "$marker"
check snapshot ""
printf '%s\000\n' "$tag" > "$marker"
check snapshot ""
rm "$marker"
check snapshot ""
echo 'PASS tagged checkout, release archive, nested extraction and untagged snapshots'
