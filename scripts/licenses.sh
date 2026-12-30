#!/bin/sh
# Writes THIRD_PARTY_NOTICES.txt: the licence texts of everything that is part
# of the program. With --check it only says whether the file is up to date.
# Needs the packages of the dashboard: make web/node_modules.
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
entry() { # name, version, directory
	found=
	for f in "$3"/LICENSE* "$3"/COPYING* "$3"/NOTICE* "$3"/PATENTS*; do
		[ -f "$f" ] || continue
		found=1
		printf '\n%s\n%s %s: %s\n%s\n\n' "$line" "$1" "$2" "${f##*/}" "$line"
		tr -d '\r' <"$f"
	done
	[ -n "$found" ] || { echo "licenses: $1 has no licence file" >&2; exit 1; }
}
line=------------------------------------------------------------------------
{
	echo "Netra contains the following third-party software. Netra itself is licensed"
	echo "under the GNU General Public License, version 3 only; see LICENSE."
	echo
	echo "The Go runtime and standard library have the same licence text as"
	echo "golang.org/x/sys below."
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/netra | sort -u >"$work/go"
	[ -s "$work/go" ] || { echo "licenses: no Go modules found" >&2; exit 1; }
	while read -r path version dir; do entry "$path" "$version" "$dir"; done <"$work/go"
	# What ends up in the browser: the packages that are not development tools,
	# and the base styles of Tailwind.
	node -e '
		const lock = require("./web/package-lock.json").packages;
		for (const [path, p] of Object.entries(lock))
			if (path && (!p.dev || path === "node_modules/tailwindcss")) console.log(path.replace(/^.*node_modules\//, ""), p.version, "web/" + path);
	' | sort >"$work/web"
	[ -s "$work/web" ] || { echo "licenses: no web packages found" >&2; exit 1; }
	while read -r path version dir; do entry "$path" "$version" "$dir"; done <"$work/web"
} >"$work/notices"
if [ "${1:-}" = --check ]; then
	cmp -s "$work/notices" THIRD_PARTY_NOTICES.txt || { echo "THIRD_PARTY_NOTICES.txt is out of date; run: make licenses" >&2; exit 1; }
else
	cat "$work/notices" >THIRD_PARTY_NOTICES.txt
fi
