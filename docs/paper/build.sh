#!/usr/bin/env bash
# Turns paper.html into a PDF with Chrome. Set CHROME to use another executable.
set -euo pipefail
cd "$(dirname "$0")"
chrome="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
profile="$(mktemp -d)"
trap 'rm -rf "$profile"' EXIT
"$chrome" --headless --disable-gpu --user-data-dir="$profile" --no-pdf-header-footer --print-to-pdf="$PWD/paper.pdf" "file://$PWD/paper.html"
# Without the time zone of whoever builds it.
perl -pi -e 's/\(D:(\d{14})[^)]*\)/"(D:".substr($1,0,8)."000000+00\x27"."00\x27)"/ge' paper.pdf
