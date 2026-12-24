#!/bin/sh
# Fonts used by build.py (SIL Open Font License). They are not kept in the repository.
set -e
cd "$(dirname "$0")"
mkdir -p fonts
B=https://raw.githubusercontent.com/google/fonts/main/ofl
curl -fsSL -o fonts/NotoSansKR.ttf "$B/notosanskr/NotoSansKR%5Bwght%5D.ttf"
curl -fsSL -o fonts/JetBrainsMono.ttf "$B/jetbrainsmono/JetBrainsMono%5Bwght%5D.ttf"
