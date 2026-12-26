#!/usr/bin/env bash
# Makes the release bundle that dvc-release signs and dvc-upgrade installs:
# a tar.gz with VERSION, LICENSE, the LICENSES of what is linked in, and in bin the
# programs of the four kinds of server: kmsd, dvc-gate, dvc-portal and
# dvc-recovery. A server runs the one it is set up for.
#
#   scripts/bundle.sh VERSION [DIR]     (DIR defaults to ./dist)
#   GOARCH=arm64 scripts/bundle.sh VERSION
#
# A bundle is made from a commit: a tree with changes that are not committed
# is refused. The same commit, version and Go toolchain give the same file,
# byte for byte, so that someone else can check a bundle by building it.
set -euo pipefail

[ $# -ge 1 ] && [ $# -le 2 ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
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
for program in kmsd dvc-gate dvc-portal dvc-recovery; do
	(cd "$top" && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=true \
		-ldflags "-X main.version=$version" -o "$work/bin/$program" "./cmd/$program")
	chmod 0755 "$work/bin/$program"
done
printf '%s\n' "$version" > "$work/VERSION"
GOARCH=$arch "$top/scripts/licenses.sh" kmsd dvc-gate dvc-portal dvc-recovery > "$work/LICENSES"
cp "$top/LICENSE" "$work/LICENSE"
chmod 0755 "$work/bin"
chmod 0644 "$work/VERSION" "$work/LICENSE" "$work/LICENSES"

file=$out/dvc-gate-kms-$version-linux-$arch.tar.gz
tar -C "$work" --sort=name --format=ustar --owner=0 --group=0 --numeric-owner --mtime="@$when" \
	-cf - VERSION LICENSE LICENSES bin | gzip -n -9 > "$file"
echo "$file"
sha256sum "$file" | cut -d' ' -f1
