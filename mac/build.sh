#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app="$PWD/.build/SnapRelay.app"
mkdir -p "$app/Contents/"{MacOS,Resources}
cp mac/Info.plist "$app/Contents/"
cp mac/SnapRelay.icns lan.sh "$app/Contents/Resources/"
swiftc -O -target "$(uname -m)-apple-macosx26.0" mac/*.swift -o "$app/Contents/MacOS/SnapRelay"
plutil -lint "$app/Contents/Info.plist"
codesign_id="${SNAPRELAY_CODESIGN_ID:-}"
if [[ -z "$codesign_id" && -f "$HOME/.snaprelay/codesign-id" ]]; then
    codesign_id="$(tr -d '[:space:]' < "$HOME/.snaprelay/codesign-id")"
fi
if [[ -n "$codesign_id" ]]; then
    codesign --force --sign "$codesign_id" --identifier dev.snaprelay.mac "$app"
elif [[ "${SNAPRELAY_REQUIRE_SIGNED:-0}" == "1" ]]; then
    echo "ERROR: Missing signing identity (SNAPRELAY_CODESIGN_ID or ~/.snaprelay/codesign-id)." >&2
    exit 1
else
    codesign --force --sign - --identifier dev.snaprelay.mac "$app"
fi
codesign --verify --deep --strict "$app"
