#!/bin/bash
set -eu
cd "$(dirname "$0")/../.."
src=assets/icon/SnapRelay.png
res=android/app/src/main/res
mkdir -p "$res/drawable-nodpi" .build/SnapRelay.iconset
# 72 dp visible canvas plus a small overscan at xxxhdpi.
sips -z 320 320 "$src" --out "$res/drawable-nodpi/snaprelay_art.png" >/dev/null
for pt in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=""
        if [[ $scale == 2 ]]; then suffix="@2x"; fi
        px=$((pt * scale))
        sips -z "$px" "$px" "$src" --out ".build/SnapRelay.iconset/icon_${pt}x${pt}${suffix}.png" >/dev/null
    done
done
iconutil -c icns .build/SnapRelay.iconset -o mac/SnapRelay.icns
