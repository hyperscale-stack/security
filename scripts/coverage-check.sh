#!/bin/sh
# Copyright 2026 Hyperscale. All rights reserved.
# Use of this source code is governed by a MIT
# license that can be found in the LICENSE file.
#
# Checks build/coverage.out, the aggregated profile `make test` writes
# (`make coverage-check`; CI runs it after `make test`):
#
#   1. the total statement coverage is at least the floor recorded in
#      scripts/coverage-floor.txt;
#   2. every package is at least at COVERAGE_PACKAGE_MIN (default 80, the
#      minimum CLAUDE.md sets);
#   3. with COVERAGE_BASE_REF (a git ref, CI sets the pull request's base),
#      the floor is not lower than the base's: it only ever goes up.
#
# When the total rises, raise the floor in the same change: the script
# prints the value to record (the total, truncated to one decimal).
set -eu

cd "$(dirname "$0")/.."

profile=build/coverage.out
floor_file=scripts/coverage-floor.txt
package_min=${COVERAGE_PACKAGE_MIN:-80}

[ -s "$profile" ] || {
	echo "coverage-check: $profile is missing: run make test first" >&2
	exit 1
}

floor=$(tr -d ' \n' <"$floor_file")
status=0

# Statements per package (the profile lists one line per block:
# file:start,end statements count).
report=$(LC_ALL=C awk 'NR > 1 {
	file = $1; sub(/:[^:]*$/, "", file); pkg = file; sub(/\/[^\/]*$/, "", pkg)
	total[pkg] += $(NF - 1); if ($NF > 0) covered[pkg] += $(NF - 1)
	all += $(NF - 1); if ($NF > 0) hit += $(NF - 1)
} END {
	for (p in total) printf "package %.2f %s\n", 100 * covered[p] / total[p], p
	printf "total %.3f\n", 100 * hit / all
}' "$profile")

total=$(echo "$report" | awk '$1 == "total" { print $2 }')

if LC_ALL=C awk -v t="$total" -v f="$floor" 'BEGIN { exit !(t + 0 < f + 0) }'; then
	echo "coverage-check: total coverage $total% is below the floor $floor% ($floor_file)" >&2
	status=1
else
	echo "coverage-check: total coverage $total% (floor $floor%)"
	suggested=$(LC_ALL=C awk -v t="$total" 'BEGIN { printf "%.1f", int(t * 10) / 10 }')
	if LC_ALL=C awk -v s="$suggested" -v f="$floor" 'BEGIN { exit !(s + 0 > f + 0) }'; then
		echo "coverage-check: the total went up: raise $floor_file to $suggested"
	fi
fi

low=$(echo "$report" | LC_ALL=C awk -v m="$package_min" '$1 == "package" && $2 + 0 < m + 0 { print "  " $3 " " $2 "%" }')
if [ -n "$low" ]; then
	echo "coverage-check: packages below $package_min%:" >&2
	echo "$low" >&2
	status=1
fi

if [ -n "${COVERAGE_BASE_REF:-}" ]; then
	base=$(git show "$COVERAGE_BASE_REF:$floor_file" 2>/dev/null | tr -d ' \n' || true)
	if [ -n "$base" ] && LC_ALL=C awk -v f="$floor" -v b="$base" 'BEGIN { exit !(f + 0 < b + 0) }'; then
		echo "coverage-check: the floor went down from $base% ($COVERAGE_BASE_REF) to $floor%" >&2
		status=1
	fi
fi

exit "$status"
