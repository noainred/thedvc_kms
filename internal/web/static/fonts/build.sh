#!/bin/sh
# Makes the two font files the page servers (portal, console) serve themselves, so that a browser on
# the company network asks nobody else for them. Both fonts are under the
# SIL Open Font License; the licence texts are kept next to them.
#
# Kept: Latin, punctuation and every Hangul syllable. Left out: Hanja
# and the other scripts, which the pages do not use; a browser
# shows such a character in a font of its own.
#
# Needs: curl, python3 with fonttools and brotli (pip install fonttools brotli).
# The source files are the ones docs/guide/fetch_fonts.sh fetches.
set -eu
cd "$(dirname "$0")"
SRC=${1:-../../../../docs/guide/fonts}
B=https://raw.githubusercontent.com/google/fonts/main/ofl
[ -f "$SRC/NotoSansKR.ttf" ] || sh ../../../../docs/guide/fetch_fonts.sh
curl -fsSL -o OFL-NotoSansKR.txt "$B/notosanskr/OFL.txt"
curl -fsSL -o OFL-JetBrainsMono.txt "$B/jetbrainsmono/OFL.txt"
COMMON="--flavor=woff2 --layout-features=kern,liga,ccmp,locl,mark,mkmk --no-hinting --desubroutinize --name-IDs=0,1,2,3,4,5,6,13,14 --notdef-outline"
python3 -m fontTools.subset "$SRC/NotoSansKR.ttf" $COMMON \
  --unicodes="U+0020-007E,U+00A0-00FF,U+2010-2027,U+2030-203B,U+20A9,U+2190-2193,U+25CB,U+25CF,U+3000-3003,U+3008-3011,U+3131-318E,U+AC00-D7A3,U+FF01-FF5E" \
  --output-file=NotoSansKR.woff2
python3 -m fontTools.subset "$SRC/JetBrainsMono.ttf" $COMMON \
  --unicodes="U+0020-007E,U+00A0-00FF,U+2010-2027" \
  --output-file=JetBrainsMono.woff2
sha256sum NotoSansKR.woff2 JetBrainsMono.woff2 > SHA256SUMS
ls -l NotoSansKR.woff2 JetBrainsMono.woff2
