#!/usr/bin/env bash
set -euo pipefail

# Local reproducible builder and verifier for SnapRelay release candidate artifacts.
# Outputs ONLY allowlisted artifacts + SHA256SUMS.txt into a caller-specified directory.
# Note: SHA-256 checksums verify integrity against a trusted manifest, NOT publisher identity.
#
# Usage:
#   ./scripts/build-release.sh --out DIR [--version 0.7.1] [--skip-apk] [--include-macos] [--allow-dirty]
#   ./scripts/build-release.sh --verify DIR

MODE="build"
OUT_DIR=""
VERSION="0.7.1"
SKIP_APK=0
INCLUDE_MACOS=0
ALLOW_DIRTY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --skip-apk) SKIP_APK=1; shift ;;
    --include-macos) INCLUDE_MACOS=1; shift ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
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
  python3 - <<'PY'
import os
import sys

listed = []
with open("SHA256SUMS.txt", "r", encoding="utf-8") as f:
    for lineno, line in enumerate(f, start=1):
        raw = line.rstrip("\r\n")
        if not raw:
            continue
        parts = raw.split(None, 1)
        if len(parts) != 2:
            sys.exit(f"ERROR: malformed line {lineno} in SHA256SUMS.txt")
        name = parts[1].lstrip("*").strip()
        if "/" in name or name in ("", ".", "..", "SHA256SUMS.txt"):
            sys.exit(f"ERROR: unsafe entry {name!r} in SHA256SUMS.txt")
        listed.append(name)

if len(listed) != len(set(listed)):
    sys.exit("ERROR: duplicate entries in SHA256SUMS.txt")

actual = []
for entry in os.listdir("."):
    if entry == "SHA256SUMS.txt":
        continue
    if os.path.islink(entry) or not os.path.isfile(entry):
        sys.exit(f"ERROR: unexpected non-regular entry {entry!r} in release directory")
    actual.append(entry)

missing = sorted(set(listed) - set(actual))
extra = sorted(set(actual) - set(listed))
if missing or extra:
    sys.exit(f"ERROR: file set mismatch in release dir (missing={missing}, extra={extra})")
PY
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c SHA256SUMS.txt
  else
    shasum -a 256 -c SHA256SUMS.txt
  fi
  echo "VERIFY_OK dir=$OUT_DIR"
  exit 0
fi

if [[ $ALLOW_DIRTY -eq 0 ]] && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [[ -n "$(git -C "$ROOT" status --porcelain)" ]]; then
    echo "ERROR: git working tree is dirty; commit changes or pass --allow-dirty for local testing." >&2
    exit 1
  fi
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
# Built deterministically with normalized uid/gid/mtime and no platform xattrs (SR-13).
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || echo 0)}"
python3 "$ROOT/scripts/export-public.py" \
  --repo "$ROOT" \
  --out "$TMP_EXPORT/src" \
  --manifest "$OUT_DIR/source-export-manifest.json"
python3 - "$TMP_EXPORT/src" "$OUT_DIR/SnapRelay-${VERSION}-source.tar.gz" "$SOURCE_DATE_EPOCH" <<'PY'
import gzip
import os
import stat
import sys
import tarfile
from pathlib import Path

src_root = Path(sys.argv[1])
out_tar = Path(sys.argv[2])
mtime = int(sys.argv[3])

rel_paths = []
for root, dirs, files in os.walk(src_root):
    dirs.sort()
    files.sort()
    for name in files:
        p = Path(root) / name
        rel_paths.append(p.relative_to(src_root))
rel_paths.sort(key=lambda p: p.as_posix())

with out_tar.open("wb") as raw_f:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, mtime=0) as gz_f:
        with tarfile.open(fileobj=gz_f, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for rel in rel_paths:
                full = src_root / rel
                st = full.lstat()
                info = tarfile.TarInfo(name=f"src/{rel.as_posix()}")
                info.size = st.st_size
                info.mtime = mtime
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
                with full.open("rb") as fh:
                    tf.addfile(info, fh)
PY

# 2. Static Linux amd64 and arm64 relay binaries built strictly from exported source.
(
  cd "$TMP_EXPORT/src/relay"
  go mod verify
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
