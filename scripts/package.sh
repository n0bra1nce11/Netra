#!/bin/sh
# Builds the release archive from the current commit, not from the working
# tree, into dist/. It builds twice, in two clean copies at different paths,
# and stops unless both archives are the same byte for byte.
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C TZ=UTC
umask 022
fail() { echo "package: $*" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || fail "there are changes that are not committed"
version=$(sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)
commit=$(git rev-parse HEAD)
name=netra-$version-linux-amd64
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() { # clean directory
	git clone --quiet --no-hardlinks . "$1/src" && cd "$1/src" && git checkout --quiet --detach "$commit" || return
	env -u GOFLAGS -u GOEXPERIMENT GOOS=linux GOARCH=amd64 GOAMD64=v1 make web build licenses-check || return
	./bin/netra --json version | grep -q '"modified": false' || { echo "the build has changes"; return 1; }
	./bin/netra --json version | grep -q "\"commit\": \"$commit\"" || { echo "the build is not from $commit"; return 1; }
	out=../$name
	mkdir -p "$out/docs"
	cp bin/netra scripts/install-launcher.sh packaging/netra.desktop LICENSE THIRD_PARTY_NOTICES.txt README.md CHANGELOG.md SECURITY.md "$out/"
	cp web/public/icon.svg "$out/netra.svg"
	cp docs/*.md "$out/docs/"
	chmod 644 "$out"/*.* "$out/LICENSE" "$out"/docs/*
	chmod 755 "$out" "$out/docs" "$out/netra" "$out/install-launcher.sh"
	tar --sort=name --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$(git show -s --format=%ct "$commit")" -C .. -cf "../$name.tar" "$name" || return
	gzip -9 -n "../$name.tar"
}
mkdir "$work/a" "$work/another"
(build "$work/a") >"$work/a.log" 2>&1 &
first=$!
(build "$work/another") >"$work/b.log" 2>&1 || { cat "$work/b.log" >&2; wait; fail "the build failed"; }
wait "$first" || { cat "$work/a.log" >&2; fail "the build failed"; }
cmp "$work/a/$name.tar.gz" "$work/another/$name.tar.gz" || fail "two builds of the same commit differ"

mkdir -p dist
rm -f "dist/$name.tar.gz" dist/SHA256SUMS
cp "$work/a/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" >SHA256SUMS)
echo "two builds of $commit are identical:"
cat dist/SHA256SUMS
