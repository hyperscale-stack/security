#!/bin/sh
# Copyright 2026 Hyperscale. All rights reserved.
# Use of this source code is governed by a MIT
# license that can be found in the LICENSE file.
#
# Mutation testing with gremlins (`make mutation`, which builds the pinned
# tools/gremlins and generates the mocks first): each mutant changes one
# operator of the code — a comparison, a negation, an && into ||, a
# break into continue, arithmetic — and the package's tests must fail.
# Opt-in and slow (minutes per package), never in CI.
#
#   MUTATION_TARGETS  "<module>:<package dir>" pairs, default the OAuth 2.0
#                     server, its grants and the JWT module
#   MUTATION_WORKERS  mutants tested at once (default: gremlins' choice)
#
# Every target writes build/mutation/<module>_<package>.json (gremlins'
# report: each mutant with its status) and the script prints a summary:
# KILLED (a test failed), LIVED (no test failed: a missing test or an
# equivalent mutant), NOT COVERED (no test runs the line), TIMED OUT. The
# run fails when a target cannot be analysed, not on LIVED mutants: review
# them in the report, and record the score in docs/oidc-conformance.md.
set -eu

cd "$(dirname "$0")/.."

root=$(pwd)
gremlins=${GREMLINS:-$root/build/bin/gremlins}
targets=${MUTATION_TARGETS:-oauth2:./grant oauth2:. jwt:.}
out=$root/build/mutation

mkdir -p "$out"

set -- --invert-logical --invert-loopctrl --test-cpu 2

if [ -n "${MUTATION_WORKERS:-}" ]; then
	set -- "$@" --workers "$MUTATION_WORKERS"
fi

for target in $targets; do
	module=${target%%:*}
	pkg=${target#*:}
	name=$(printf '%s_%s' "$module" "$pkg" | sed 's|[./]\{1,\}|_|g; s|_\{2,\}|_|g; s|_$||')

	echo "==> mutation $module $pkg"
	(cd "$module" && "$gremlins" unleash "$@" -o "$out/$name.json" "$pkg") | tee "$out/$name.log" |
		grep -E '^(Killed|Lived|Not covered|Timed out|Errored|Mutator coverage|Test efficacy|Mutant coverage)' || true

	[ -s "$out/$name.json" ] || {
		echo "mutation: no report for $module $pkg ($out/$name.log)" >&2
		exit 1
	}
done

echo "mutation: reports in $out"
