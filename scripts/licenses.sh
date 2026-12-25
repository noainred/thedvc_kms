#!/usr/bin/env bash
# Prints the licences of everything that is linked into the programs of a
# release but is not ours: the Go standard library, the modules, the fonts.
# scripts/bundle.sh puts it into the bundle as LICENSES. A module without a
# licence text stops it: such a module may not be handed on.
#
#   scripts/licenses.sh [PROGRAM...]    (of cmd/, defaults to those of a bundle)
set -euo pipefail
export LC_ALL=C GOOS=linux CGO_ENABLED=0
cd "$(dirname "$0")/.."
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
part "The Go standard library, $(go env GOVERSION)" "$(go env GOROOT)/LICENSE"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' "${@/#/./cmd/}" | sort -u |
	while read -r path version dir; do
		mapfile -t files < <(find "$dir" -maxdepth 1 -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) | sort)
		[ ${#files[@]} -gt 0 ] || { echo "$path $version has no licence text" >&2; exit 1; }
		part "$path $version" "${files[@]}"
	done
for f in internal/web/static/fonts/OFL-*.txt; do
	part "The font $(basename "${f#*OFL-}" .txt)" "$f"
done
