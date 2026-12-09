#!/bin/sh
# Copyright 2026 Hyperscale. All rights reserved.
# Use of this source code is governed by a MIT
# license that can be found in the LICENSE file.
#
# Fuzzes every Fuzz* target of the workspace beyond its seeds (`make fuzz`;
# the "Fuzz" workflow runs it every week). `make test` runs the seeds only.
#
#   FUZZTIME     how long each target runs (go test -fuzztime), default 1m
#   FUZZ_FILTER  an extended regular expression: only the targets whose
#                "<package> <Fuzz name>" line matches it run (default: all)
#   FUZZ_LIST    set to 1 to print the targets and run nothing
#
# The targets run one after another, each with go test's default number of
# workers (GOMAXPROCS). The inputs that widen coverage accumulate in the Go
# build cache ($(go env GOCACHE)/fuzz), which the workflow keeps between
# runs. A failing input is written by go test into the package's
# testdata/fuzz/<Fuzz name>/ directory: the script runs every target, lists
# those new files and exits 1. Commit such a file with the fix, as a seed:
# from then on `make test` replays it.
set -eu

cd "$(dirname "$0")/.."

fuzztime=${FUZZTIME:-1m}
filter=${FUZZ_FILTER:-.}

# Every module of the workspace but the examples and the tools, as
# "<module dir> <package import path> <Fuzz name>" lines.
targets=$(
	go list -f '{{.Dir}}' -m | sort | while read -r dir; do
		case $dir in (*/examples | */examples/*) continue ;; esac
		(cd "$dir" && go test -list '^Fuzz' ./... 2>/dev/null) | awk -v dir="$dir" '
			/^Fuzz/ { names[n++] = $1; next }
			/^ok/ { for (i = 0; i < n; i++) print dir, $2, names[i]; n = 0 }'
	done | grep -E -- "$filter" || true
)

if [ -z "$targets" ]; then
	echo "fuzz: no target matches FUZZ_FILTER=$filter" >&2
	exit 1
fi

if [ "${FUZZ_LIST:-}" = 1 ]; then
	echo "$targets" | awk '{ print $2, $3 }'
	exit 0
fi

failed=
marker=$(mktemp)
trap 'rm -f "$marker"' EXIT INT TERM

echo "$targets" | {
	while read -r dir pkg name; do
		echo "==> fuzz $pkg $name ($fuzztime)"
		if ! (cd "$dir" && go test -run '^$' -fuzz "^$name\$" -fuzztime "$fuzztime" "$pkg"); then
			failed="$failed $pkg:$name"
		fi
	done

	if [ -n "$failed" ]; then
		echo "fuzz: failing targets:$failed" >&2
		echo "fuzz: failing inputs written since the start:" >&2
		find . -path '*/testdata/fuzz/*' -type f -newer "$marker" -print >&2
		exit 1
	fi
}

echo "fuzz: every target ran $fuzztime without failure"
