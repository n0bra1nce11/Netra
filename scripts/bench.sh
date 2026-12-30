#!/bin/sh
# Measures Netra and prints the results as Markdown. Nothing leaves this
# computer: the program runs in the isolated lab, on synthetic data. Run it on
# an idle computer; it takes about two minutes. Needs: make web build.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bin=$PWD/bin/netra
echo "- commit: $("$bin" version | tr '\n' ' ')"
echo "- processor: $(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1), $(getconf _NPROCESSORS_ONLN) threads, load $(cut -d' ' -f1 /proc/loadavg) at the start"
echo "- memory: $(awk '/MemTotal/ {printf "%.0f GiB", $2/1048576}' /proc/meminfo); system: $(uname -sr)"
echo "- program: $(($(wc -c <"$bin") / 1024 / 1024)) MiB"
echo
echo "| What | Result |"
echo "|---|---|"
fail() { cat "$1" >&2; exit 1; }
NETRA_MEASURE=$bin scripts/lab.sh go test -count=1 -run '^TestMeasure$' -v ./internal/lab >"$work/lab" 2>&1 || fail "$work/lab"
sed -n 's/^MEASURED //p' "$work/lab"
NETRA_SEED=$work/seed go test -count=1 -run '^TestDataSet$' ./internal/bench >"$work/seed.log" 2>&1 || fail "$work/seed.log"
NETRA_MEASURE=$bin NETRA_SEED=$work/seed scripts/lab.sh npm --prefix web run e2e >"$work/web" 2>&1 || fail "$work/web"
sed -n 's/^MEASURED //p' "$work/web"
echo
echo '```'
go test -count=5 -run '^$' -bench . -benchtime 300ms -benchmem ./internal/bench | tee "$work/bench" | grep '^Benchmark' | awk '
	{ n=$1; sub(/-[0-9]+$/, "", n); if (!(n in c)) order[++k]=n; v[n, ++c[n]]=$3
	  for (i=4; i<=NF; i++) if ($i == "B/op") mem[n]=$(i-1) }
	END { for (j=1; j<=k; j++) { n=order[j]; m=c[n]
		for (a=1; a<=m; a++) for (b=a+1; b<=m; b++) if (v[n,b]+0 < v[n,a]+0) { t=v[n,a]; v[n,a]=v[n,b]; v[n,b]=t }
		printf "%-34s median of %d: %10.3f ms  (%.3f to %.3f)  %8.1f KiB allocated\n", n, m, v[n,int((m+1)/2)]/1e6, v[n,1]/1e6, v[n,m]/1e6, mem[n]/1024 } }'
echo '```'
