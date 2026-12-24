#!/usr/bin/env bash
# Runs every fuzz target in the module for a while, one after another.
#   scripts/fuzz.sh [time per target, default 30s]
# A target that finds a failing input stops the run; go writes the input
# under testdata/fuzz/ of its package, and it belongs in the repository
# with the fix.
set -euo pipefail
cd "$(dirname "$0")/.."
per="${1:-30s}"
count=0
for pkg in $(go list ./...); do
	targets=$(go test -list '^Fuzz' "$pkg" | grep '^Fuzz' || true)
	for target in $targets; do
		echo "== $pkg $target ($per)"
		go test -run '^$' -fuzz "^${target}\$" -fuzztime "$per" "$pkg"
		count=$((count + 1))
	done
done
if [ "$count" -eq 0 ]; then
	echo "no fuzz target found" >&2
	exit 1
fi
echo "$count fuzz targets ran without a finding"
