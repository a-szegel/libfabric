#!/bin/sh
#
# Every pytest file and test config in the source tree must be named in
# nobase_dist_config_DATA, or it is not installed. A file that is missing from
# that list still collects and still runs from a source tree, so nothing about
# it looks wrong until somebody runs the installed fabtests, which quietly has
# fewer tests. Eleven files were in that state at once before this check
# existed, including a provider's only coverage of two paths.
#
# Run by "make check". The list is passed in by the Makefile rather than parsed
# out of it, so files listed in a prov/*/Makefile.include count too.
#
#   check-data-list.sh <srcdir> <file>...

srcdir=$1
[ -n "$srcdir" ] || { echo "usage: $0 <srcdir> <file>..." >&2; exit 2; }
shift

listed=" $* "
missing=0
checked=0

for f in $(cd "$srcdir" && find pytest test_configs -type f \
		\( -name '*.py' -o -name '*.test' -o -name '*.exclude' \
		   -o -name '*.json' -o -name '*.ini' -o -name '*.yaml' \) \
		2>/dev/null | grep -v __pycache__ | sort); do
	checked=$((checked + 1))
	case "$listed" in
	*" $f "*) ;;
	*)
		echo "$f is not in nobase_dist_config_DATA: it will not be installed" >&2
		missing=$((missing + 1))
		;;
	esac
done

# A check that can only pass is not a check. If the find above matched nothing
# the list cannot have been verified, so say so and fail rather than report a
# clean tree.
if [ "$checked" -eq 0 ]; then
	echo "check-data-list: found no data files under $srcdir; refusing to report a clean list" >&2
	exit 2
fi

if [ "$missing" -gt 0 ]; then
	echo "check-data-list: $missing of $checked data file(s) would not be installed" >&2
	exit 1
fi

echo "check-data-list: all $checked data files are in the install list"
exit 0
