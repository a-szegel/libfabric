#!/bin/sh
#
# Everything the source tree carries under pytest/, test_configs/ and scripts/
# must be named in a Makefile list, or the build quietly drops it.
#
# Two different failures, which is why there are two lists:
#
#   INSTALLED  a pytest file or test config missing from nobase_dist_config_DATA
#              is not installed. It still collects and still runs from a source
#              tree, so nothing looks wrong until somebody runs the installed
#              fabtests, which has fewer tests. Eleven files were in that state
#              at once, including a provider's only coverage of two paths.
#
#   DISTRIBUTED  a script missing from every dist list is not in the release
#              tarball. It works in a git checkout -- which is where CI runs --
#              and is absent from the tarball a user builds, so a CI step that
#              calls it fails only there. Six files under scripts/ were in that
#              state, three of them added by the commit that made CI call one.
#
# The name says "data list" because that is what it started as; it now checks
# both, and renaming it would churn two Makefile lists for no behaviour.
#
# Run by "make check". The lists are passed in by the Makefile rather than
# parsed out of it, so a file listed in a prov/*/Makefile.include counts too.
#
#   check-data-list.sh <srcdir> --installed <file>... --dist <file>...

srcdir=$1
[ -n "$srcdir" ] || {
	echo "usage: $0 <srcdir> --installed <file>... --dist <file>..." >&2
	exit 2
}
shift

installed=""
dist=""
group=""
for arg in "$@"; do
	case "$arg" in
	--installed) group=installed ;;
	--dist) group=dist ;;
	*)
		case "$group" in
		installed) installed="$installed $arg" ;;
		dist) dist="$dist $arg" ;;
		esac
		;;
	esac
done
installed=" $installed "
dist=" $dist "

# Files the harness needs that the extension match below does not catch, named
# one at a time on purpose. The alternative is a wider extension match, and a
# wider match fails the build on every .txt and .md anybody drops anywhere in
# these directories -- files that are nobody's business here. A named entry
# says what it covers and covers nothing else.
#
#   pytest/requirements.txt  the harness's own declared dependencies. Without
#                            it an installed fabtests cannot run
#                            "pip install -r requirements.txt" against itself.
named_data="pytest/requirements.txt"

missing=0
stale=0
checked_data=0
checked_named=0
checked_scripts=0

for f in $(cd "$srcdir" && find pytest test_configs -type f \
		\( -name '*.py' -o -name '*.test' -o -name '*.exclude' \
		   -o -name '*.json' -o -name '*.ini' -o -name '*.yaml' \) \
		2>/dev/null | grep -v __pycache__ | sort); do
	checked_data=$((checked_data + 1))
	case "$installed" in
	*" $f "*) ;;
	*)
		echo "$f is not in nobase_dist_config_DATA: it will not be installed" >&2
		missing=$((missing + 1))
		;;
	esac
done

for f in $named_data; do
	# A named entry that no longer exists in the tree is a stale list, not a
	# pass: it would quietly stop checking anything.
	if [ ! -f "$srcdir/$f" ]; then
		echo "$f is named in this check and not in the tree: the named list is stale" >&2
		stale=$((stale + 1))
		continue
	fi
	checked_named=$((checked_named + 1))
	case "$installed" in
	*" $f "*) ;;
	*)
		echo "$f is not in nobase_dist_config_DATA: it will not be installed" >&2
		missing=$((missing + 1))
		;;
	esac
done

# scripts/ may be installed or not; what matters is that something distributes
# it, so both lists count here.
for f in $(cd "$srcdir" && find scripts -type f 2>/dev/null |
		grep -v __pycache__ | sort); do
	checked_scripts=$((checked_scripts + 1))
	case "$installed$dist" in
	*" $f "*) ;;
	*)
		echo "$f is in no Makefile list: it will not be in the tarball" >&2
		missing=$((missing + 1))
		;;
	esac
done

# A check that can only pass is not a check. If either search matched nothing
# then that half was not verified, so say so and fail rather than report a clean
# tree.
if [ "$checked_data" -eq 0 ] || [ "$checked_scripts" -eq 0 ]; then
	echo "check-data-list: found $checked_data data file(s) and" \
	     "$checked_scripts script(s) under $srcdir; refusing to report a" \
	     "clean list" >&2
	exit 2
fi

if [ "$stale" -gt 0 ]; then
	echo "check-data-list: $stale named file(s) are not in the tree; fix the" \
	     "named list in this script" >&2
	exit 2
fi

if [ "$missing" -gt 0 ]; then
	echo "check-data-list: $missing file(s) of" \
	     "$((checked_data + checked_named + checked_scripts))" \
	     "would be dropped by the build" >&2
	exit 1
fi

echo "check-data-list: all $checked_data data files and $checked_named named" \
     "file(s) are installed, and all $checked_scripts scripts are distributed"
exit 0
