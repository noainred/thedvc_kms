#!/usr/bin/env bash
# Prints the licences of everything that is linked into the programs of a
# release but is not ours: the Go standard library, the modules, the fonts.
# scripts/bundle.sh puts it into the bundle as LICENSES. A module without a
# licence text stops it: such a module may not be handed on.
#
#   scripts/licenses.sh [PROGRAM...]    (of cmd/, defaults to those of a bundle)
#   scripts/licenses.sh --go            only the licence of Go itself
set -euo pipefail
export LC_ALL=C GOOS=linux CGO_ENABLED=0
cd "$(dirname "$0")/.."

# Where the licence of Go is. A distribution keeps it with the other licences
# or with the documentation, and a machine set up without documentation (every
# build container) then has none: packaging/rpm/build.sh puts one next to the
# sources for those.
golicense() {
	local f
	for f in "$(go env GOROOT)/LICENSE" /usr/share/licenses/golang/LICENSE /usr/share/doc/golang/LICENSE LICENSE-golang; do
		[ ! -s "$f" ] || { echo "$f"; return; }
	done
	echo "the licence of Go is nowhere on this machine" >&2
	return 1
}
if [ "${1-}" = --go ]; then
	golang=$(golicense)
	exec cat -- "$golang"
fi
[ $# -gt 0 ] || set -- kmsd dvc-gate dvc-portal dvc-recovery

part() { # title, files
	printf '%s\n%s\n\n' "$1" "$(printf '%s' "$1" | sed 's/./=/g')"
	shift
	cat -- "$@"
	printf '\n\n'
}

echo "The programs of this release contain the following works of others. The"
echo "modules are unchanged; of the fonts, only the letters that are needed are there."
echo "The source of a module is at https://proxy.golang.org/MODULE/@v/VERSION.zip"
printf '\n\n'
golang=$(golicense)
part "The Go standard library, $(go env GOVERSION)" "$golang"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' "${@/#/./cmd/}" | sort -u |
	while read -r path version dir; do
		dir=${dir:-vendor/$path} # of a build from vendor/
		mapfile -t files < <(find "$dir" -maxdepth 1 -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort)
		[ ${#files[@]} -gt 0 ] || { echo "$path $version has no licence text" >&2; exit 1; }
		part "$path $version" "${files[@]}"
	done
for f in internal/web/static/fonts/OFL-*.txt; do
	part "The font $(basename "${f#*OFL-}" .txt)" "$f"
done
