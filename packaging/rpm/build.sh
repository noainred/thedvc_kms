#!/usr/bin/env bash
# Builds the rpm packages on Rocky Linux 9 or 10 (or another machine with
# the same rpm-build, systemd-rpm-macros and golang).
#
#   packaging/rpm/build.sh sources VERSION DIR   write the source archives into DIR
#   packaging/rpm/build.sh rpm     VERSION DIR   build from the archives in DIR
#   packaging/rpm/build.sh all     VERSION DIR   both
#
# "sources" needs git, go and the network (to fetch the Go modules).
# "rpm" needs neither git nor the network.
#
# A package is made from a commit: "sources" refuses a tree with changes
# that are not committed. The packages are not signed here; sign them with
# your own key (rpmsign) before they go into a repository.
set -euo pipefail

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -eq 3 ] || usage
step=$1 version=$2 dir=$3
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "version must look like 1.5.0" >&2; exit 2; }

top=$(cd "$(dirname "$0")/../.." && pwd)
name=dvc-gate-kms-$version
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)

sources() {
	if [ -n "$(git -C "$top" status --porcelain)" ]; then
		echo "the tree has changes that are not committed; a package is made from a commit" >&2
		exit 1
	fi
	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	git -C "$top" archive --format=tar --prefix="$name/" HEAD | tar -x -C "$work"
	git -C "$top" archive --format=tar.gz --prefix="$name/" -o "$dir/$name.tar.gz" HEAD
	(cd "$work/$name" && go mod vendor)
	"$top/scripts/licenses.sh" --go > "$work/$name/LICENSE-golang"
	tar -czf "$dir/$name-vendor.tar.gz" -C "$work/$name" vendor LICENSE-golang
	cp "$top"/packaging/systemd/*.sysusers "$dir/"
	cp "$top/packaging/rpm/dvc-gate-kms.spec" "$dir/"
	echo "sources for $version are in $dir"
}

rpm() {
	for f in "$name.tar.gz" "$name-vendor.tar.gz" dvc-kms.sysusers dvc-gate.sysusers dvc-portal.sysusers dvc-recovery.sysusers dvc-gate-kms.spec; do
		[ -f "$dir/$f" ] || { echo "$dir/$f is missing; run the sources step first" >&2; exit 1; }
	done
	rpmbuild -ba "$dir/dvc-gate-kms.spec" \
		--define "dvc_version $version" \
		--define "_sourcedir $dir" \
		--define "_topdir $dir/rpmbuild" \
		--define "_rpmdir $dir" \
		--define "_srcrpmdir $dir" \
		--define "source_date_epoch_from_changelog 0"
	echo "packages:"
	find "$dir" -maxdepth 2 -name '*.rpm' | sort
}

case $step in
sources) sources ;;
rpm) rpm ;;
all) sources; rpm ;;
*) usage ;;
esac
