#!/bin/sh
# Copyright 2026 Hyperscale. All rights reserved.
# Use of this source code is governed by a MIT
# license that can be found in the LICENSE file.
#
# Mutation testing with gremlins (`make mutation`, which builds the pinned
# tools/gremlins and generates the mocks first): each mutant changes one
# operator of the code — a comparison, a negation, an && into ||, a
# break into continue, arithmetic — and the module's tests must fail: the
# tests of the mutated package and of the packages that import it
# (--cross-package), since a check of clientauth is exercised by the
# server's tests too.
# Opt-in and slow (tens of minutes), never in CI. Run it on an idle
# machine: a loaded one turns slow tests into TIMED OUT mutants.
#
#   MUTATION_MODULES  the modules to mutate, default oauth2 and jwt (the
#                     OAuth 2.0 server with its grants, and JWT): every
#                     package of the module, its nested modules left out
#   MUTATION_WORKERS  mutants tested at once (default: gremlins' choice)
#
# Each module writes build/mutation/<module>.json (gremlins' report: every
# mutant with its status) and .log, and the script prints, per package,
# KILLED (a test failed), LIVED (no test failed: a missing test or an
# equivalent mutant), NOT COVERED (no test runs the line) and TIMED OUT.
# The run fails when a module cannot be analysed, not on LIVED mutants:
# review them in the report, and record the score in
# docs/oidc-conformance.md.
set -eu

cd "$(dirname "$0")/.."

root=$(pwd)
gremlins=${GREMLINS:-$root/build/bin/gremlins}
modules=${MUTATION_MODULES:-oauth2 jwt}
out=$root/build/mutation

command -v jq >/dev/null 2>&1 || {
	echo "mutation: jq is required" >&2
	exit 1
}

mkdir -p "$out"

for module in $modules; do
	set -- --invert-logical --invert-loopctrl --cross-package --test-cpu 2

	if [ -n "${MUTATION_WORKERS:-}" ]; then
		set -- "$@" --workers "$MUTATION_WORKERS"
	fi

	# A nested module (oauth2/store/sql, ...) has tests of its own that
	# this module's run never executes: leave its files out.
	for nested in $(cd "$module" && find . -mindepth 2 -name go.mod | sed 's|^\./||; s|/go.mod$||'); do
		set -- "$@" --exclude-files "^$nested/"
	done

	name=$(printf '%s' "$module" | tr '/' '_')

	echo "==> mutation $module"
	(cd "$module" && "$gremlins" unleash "$@" -o "$out/$name.json" .) >"$out/$name.log" 2>&1 || true

	[ -s "$out/$name.json" ] || {
		echo "mutation: no report for $module (see $out/$name.log)" >&2
		exit 1
	}

	jq -r '[.files[] | .file_name as $f | .mutations[] | {pkg: ($f | if test("/") then sub("/[^/]*$"; "") else "." end), status}]
		| group_by(.pkg)[]
		| "\(.[0].pkg)\tkilled \(map(select(.status == "KILLED")) | length)\tlived \(map(select(.status == "LIVED")) | length)\tnot covered \(map(select(.status == "NOT COVERED")) | length)\ttimed out \(map(select(.status == "TIMED OUT")) | length)"' \
		"$out/$name.json"
	jq -r '"total\tkilled \(.mutants_killed)\tlived \(.mutants_lived)\tnot covered \(.mutants_not_covered)\tefficacy \(.test_efficacy * 100 | floor / 100)%\tmutant coverage \(.mutations_coverage * 100 | floor / 100)%"' "$out/$name.json"
done

echo "mutation: reports in $out"
