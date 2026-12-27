#!/usr/bin/env bash
set -euo pipefail

# Local reproducible builder and verifier for SnapRelay release candidate artifacts.
# Outputs ONLY allowlisted artifacts + SHA256SUMS.txt into a caller-specified directory.
# Note: SHA-256 checksums verify integrity against a trusted manifest, NOT publisher identity.
#
# Usage:
#   ./scripts/build-release.sh --out DIR [--version 0.6.0] [--skip-apk] [--include-macos]
#   ./scripts/build-release.sh --verify DIR

MODE="build"
OUT_DIR=""
VERSION="0.6.0"
SKIP_APK=0
INCLUDE_MACOS=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --skip-apk) SKIP_APK=1; shift ;;
    --include-macos) INCLUDE_MACOS=1; shift ;;
    --verify) MODE="verify"; OUT_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '3,11p' "$0"; exit 0 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

[[ -n "$OUT_DIR" ]] || { echo "Missing --out or --verify DIR" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [[ "$MODE" == "verify" ]]; then
  cd "$OUT_DIR"
  [[ -f SHA256SUMS.txt ]] || { echo "Missing SHA256SUMS.txt in $OUT_DIR" >&2; exit 1; }
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS.txt
  else
    shasum -a 256 -c SHA256SUMS.txt
  fi
  echo "VERIFY_OK dir=$OUT_DIR"
  exit 0
fi

[[ "$VERSION" =~ ^[0-9][0-9A-Za-z.+_-]{0,63}$ ]] || { echo "Invalid version" >&2; exit 1; }
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd -P)"
export COPYFILE_DISABLE=1
if [[ -n "$(ls -A "$OUT_DIR")" ]]; then
  echo "ERROR: output directory must be empty: $OUT_DIR" >&2
  exit 1
fi

TMP_EXPORT="$(mktemp -d)"
trap 'rm -rf "$TMP_EXPORT"' EXIT

# 1. Whitelist-exported sanitized source tarball (no .git, no audits, no raw screenshots).
python3 "$ROOT/scripts/export-public.py" \
  --repo "$ROOT" \
  --out "$TMP_EXPORT/src" \
  --manifest "$OUT_DIR/source-export-manifest.json"
tar -C "$TMP_EXPORT" -czf "$OUT_DIR/SnapRelay-${VERSION}-source.tar.gz" src

# 2. Static Linux amd64 and arm64 relay binaries built strictly from exported source.
(
  cd "$TMP_EXPORT/src/relay"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" \
    -o "$OUT_DIR/snaprelay-relay-${VERSION}-linux-amd64" .
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" \
    -o "$OUT_DIR/snaprelay-relay-${VERSION}-linux-arm64" .
)

# 3. Android release APK (only when external signing config is supplied and --skip-apk is absent).
if [[ $SKIP_APK -eq 0 ]]; then
  [[ "${SNAPRELAY_VERSION_CODE:-}" =~ ^[1-9][0-9]{0,9}$ ]] && (( SNAPRELAY_VERSION_CODE > 5 && SNAPRELAY_VERSION_CODE <= 2100000000 )) || {
    echo "Set SNAPRELAY_VERSION_CODE to a new integer above 5" >&2
    exit 1
  }
  bash "$TMP_EXPORT/src/scripts/verify-gradle-wrapper.sh"
  (
    cd "$TMP_EXPORT/src/android"
    ./gradlew --no-daemon assembleRelease -Psnaprelay.allowUnsignedRelease=false \
      -PsnaprelayVersionName="$VERSION" -PsnaprelayVersionCode="${SNAPRELAY_VERSION_CODE:?Set a new version code}"
  )
  cp "$TMP_EXPORT/src/android/app/build/outputs/apk/release/app-release.apk" \
    "$OUT_DIR/SnapRelay-${VERSION}-android-release.apk"
else
  echo "NOTE: Skipped signed APK build (--skip-apk)." >&2
fi

# 4. Optional macOS Plan D installer package (.dmg), built strictly from exported source.
if [[ $INCLUDE_MACOS -eq 1 ]]; then
  [[ "$(uname -s)" == "Darwin" ]] || { echo "ERROR: --include-macos requires macOS" >&2; exit 1; }
  ARCH="$(uname -m)"
  (
    cd "$TMP_EXPORT/src"
    SNAPRELAY_REQUIRE_SIGNED=1 ./mac/build.sh
  )
  DMG_STAGE="$TMP_EXPORT/dmg-stage"
  mkdir -p "$DMG_STAGE"
  ditto "$TMP_EXPORT/src/.build/SnapRelay.app" "$DMG_STAGE/SnapRelay.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  cat > "$DMG_STAGE/INSTALL.txt" <<EOF
SnapRelay ${VERSION} for macOS (${ARCH})

1. Drag SnapRelay.app to Applications (or ~/Applications).
2. This package is signed with SnapRelay's dedicated 10-year self-signed project certificate
   (not Apple Developer ID notarized). On first launch on a new Mac, macOS Gatekeeper will
   prompt for confirmation; verify SHA256SUMS.txt before opening, or build from source via
   ./mac/install.sh.
3. Grant Local Network permission (and optionally Bluetooth permission if enabling RFCOMM).
EOF
  hdiutil create \
    -volname "SnapRelay ${VERSION}" \
    -srcfolder "$DMG_STAGE" \
    -ov -format UDZO \
    "$OUT_DIR/SnapRelay-${VERSION}-macos-${ARCH}.dmg" >/dev/null
fi

# 5. Generate SHA-256 checksum manifest for all whitelisted artifacts.
(
  cd "$OUT_DIR"
  rm -f SHA256SUMS.txt
  shasum -a 256 SnapRelay-*-source.tar.gz snaprelay-relay-*-linux-* source-export-manifest.json \
    $(ls SnapRelay-*-android-release.apk SnapRelay-*-macos-*.dmg 2>/dev/null || true) > SHA256SUMS.txt
)
echo "BUILD_RELEASE_OK dir=$OUT_DIR"
echo "Reminder: SHA256SUMS.txt confirms file integrity only; publisher identity requires signed tags/attestations."
