#!/bin/sh
# Fuzzes every parser of untrusted input, all at the same time, and prints one
# line of results for each. A failure leaves its input under testdata/fuzz.
#
# usage: scripts/fuzz.sh [time for each target, default 60s]
set -eu
cd "$(dirname "$0")/.."
for_each=${1:-60s}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
grep -rn --include='*_test.go' -o '^func Fuzz[A-Za-z0-9_]*' internal | sed 's|/[^/]*_test.go:[0-9]*:func | |' | sort >"$out/targets"
[ -s "$out/targets" ] || { echo "no fuzz targets" >&2; exit 1; }
# The targets share about five eighths of the processors.
workers=$(($(getconf _NPROCESSORS_ONLN) * 5 / 8 / $(wc -l <"$out/targets")))
[ "$workers" -ge 1 ] || workers=1
run() { # package, target
	start=$(date +%s)
	if GOMEMLIMIT=1GiB go test -run '^$' -fuzz "^$2\$" -fuzztime "$for_each" -parallel "$workers" "./$1" >"$out/$2.log" 2>&1; then r=ok; else r=FAILED; fi
	last=$(grep '^fuzz: elapsed' "$out/$2.log" | tail -1 | sed 's/^fuzz: //')
	echo "$r $2 ($1) wall $(($(date +%s) - start))s: $last"
	if [ $r = FAILED ]; then tail -30 "$out/$2.log"; touch "$out/failed"; fi
}
while read -r package target; do run "$package" "$target" & done <"$out/targets"
wait
[ ! -e "$out/failed" ]
