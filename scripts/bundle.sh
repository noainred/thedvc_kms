#!/usr/bin/env bash
# Makes the release bundle that dvc-release signs and dvc-upgrade installs:
# a tar.gz with VERSION and bin/kmsd.
#
#   scripts/bundle.sh VERSION [DIR]     (DIR defaults to ./dist)
#   GOARCH=arm64 scripts/bundle.sh VERSION
#
# A bundle is made from a commit: a tree with changes that are not committed
# is refused. The same commit, version and Go toolchain give the same file,
# byte for byte, so that someone else can check a bundle by building it.
set -euo pipefail

[ $# -ge 1 ] && [ $# -le 2 ] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
version=$1
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 1.5.0" >&2; exit 2; }

top=$(cd "$(dirname "$0")/.." && pwd)
out=${2:-$top/dist}
arch=${GOARCH:-amd64}

if [ -n "$(git -C "$top" status --porcelain)" ]; then
	echo "the tree has changes that are not committed; a bundle is made from a commit" >&2
	exit 1
fi
when=$(git -C "$top" log -1 --format=%ct)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$out"
(cd "$top" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=true \
	-ldflags "-X main.version=$version" -o "$work/bin/kmsd" ./cmd/kmsd)
printf '%s\n' "$version" > "$work/VERSION"
chmod 0755 "$work/bin" "$work/bin/kmsd"
chmod 0644 "$work/VERSION"

file=$out/dvc-gate-kms-$version-linux-$arch.tar.gz
tar -C "$work" --sort=name --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$when" \
	-cf - VERSION bin | gzip -n -9 > "$file"
echo "$file"
sha256sum "$file" | cut -d' ' -f1
