#!/bin/sh
# Tries the release archive in dist/ as a new user would: checks it, unpacks
# it, installs it into an empty home directory, uses it in the isolated lab and
# removes it again.
set -eu
fail() { echo "smoke: FAIL: $*" >&2; exit 1; }
if [ "${1:-}" != in-lab ]; then
	cd "$(dirname "$0")/.."
	version=$(sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)
	NETRA_SMOKE=$(mktemp -d); export NETRA_SMOKE
	trap 'rm -rf "$NETRA_SMOKE"' EXIT
	(cd dist && sha256sum --check --strict SHA256SUMS) || fail "checksum"
	tar -xzf "dist/netra-$version-linux-amd64.tar.gz" -C "$NETRA_SMOKE"
	scripts/lab.sh "$PWD/scripts/smoke.sh" in-lab "$NETRA_SMOKE/netra-$version-linux-amd64" "$version"
	exit
fi
release=$2 version=$3
ok() { echo "smoke: ok: $*"; }
# Nothing of the source tree, of Go or of Node is within reach from here on.
cd /
export HOME="$NETRA_SMOKE/home" PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset XDG_DATA_HOME XDG_STATE_HOME NETRA_STATE_DIR 2>/dev/null || :
mkdir "$HOME"
as_user() { unshare --user --map-user=1000 --map-group=1000 "$@"; }
field() { sed -n "s/^ *\"$1\": \"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}\$/\1/p" | head -1; }
trap '[ ! -x "$HOME/.local/bin/netra" ] || as_user "$HOME/.local/bin/netra" stop >/dev/null 2>&1 || :' EXIT

for f in netra install-launcher.sh netra.desktop netra.svg LICENSE THIRD_PARTY_NOTICES.txt README.md docs/INSTALLATION.md; do [ -s "$release/$f" ] || fail "$f is missing"; done
if ldd "$release/netra" >/dev/null 2>&1; then fail "the program needs shared libraries"; fi
ok "the archive is complete and the program stands alone"

as_user "$release/install-launcher.sh" >/dev/null
netra() { as_user "$HOME/.local/bin/netra" "$@"; }
[ ! -e "$HOME/.local/state/netra" ] && [ ! -e "$HOME/.config" ] || fail "the installer started or registered something"
[ "$(netra --json version | field version)" = "$version" ] || fail "version"
[ "$(netra --json version | field modified)" = false ] || fail "built from changed sources"
ok "installed: $(netra version)"

ping -c1 -W1 10.77.0.1 >/dev/null 2>&1 || :
netra doctor >/dev/null || fail "doctor"
if netra scope preview --interface lab0 --target 8.8.8.8 --ports 80 >/dev/null 2>&1; then fail "a public address was accepted"; fi
if netra scope approve --interface lab0 --target 10.77.0.5 --ports 80 </dev/null >/dev/null 2>&1; then fail "approved without the statement"; fi
if netra scan --approval none >/dev/null 2>&1; then fail "scanned without an approval"; fi
ok "public addresses, missing statements and missing approvals are refused"

approval=$(netra --json scope approve --interface lab0 --target 10.77.0.5 --target 10.77.0.6 --ports 22,18080,18443 --name Smoke --authorized 2>/dev/null | field id)
[ -n "$approval" ] || fail "no approval"
run=$(netra --json scan --approval "$approval" 2>/dev/null | field id)
[ -n "$run" ] || fail "no run"
netra endpoint list | grep -q 18080 || fail "the web page on port 18080 was not found"
netra device list | grep -q 10.77.0.5 || fail "the device was not found"
ok "a scan found the web page on an unusual port"

app=$(netra --json app add --name "Smoke application" | field id)
endpoint=$(netra --json endpoint list --search 18080 | field id)
netra app link "$app" "$endpoint" --environment test >/dev/null
netra app show "$app" | grep -q 18080 || fail "the link is missing"
ok "an application holds its endpoint"

netra report "$run" --format html --output "$HOME/report.html" >/dev/null
[ -s "$HOME/report.html" ] || fail "no report"
if grep -q '10\.77\.0\.' "$HOME/report.html"; then fail "the report shows addresses"; fi
netra report "$run" --format json --addresses | grep -q '10\.77\.0\.5' || fail "the full report has no addresses"
ok "reports hide addresses unless asked"

netra open --print | grep -q 'http://127.0.0.1:.*#token=' || fail "open"
netra schedule add --name Hourly --approval "$approval" --every 1h >/dev/null
netra monitor start >/dev/null
netra monitor status | grep -qi 'on\|running' || fail "monitoring does not run"
netra storage backup "$HOME/backup.db" >/dev/null
netra stop | grep -q stopped || fail "stop"
netra stop | grep -q 'not running' || fail "something started it again"
ok "the dashboard, monitoring, backup and stop work"

as_user "$release/install-launcher.sh" --uninstall >/dev/null
[ ! -e "$HOME/.local/bin/netra" ] && [ ! -e "$HOME/.local/share/applications/netra.desktop" ] || fail "uninstall left files"
[ -s "$HOME/.local/state/netra/netra.db" ] || fail "uninstall removed the data"
ok "uninstall removed the program and kept the data"
echo "smoke: PASS"
