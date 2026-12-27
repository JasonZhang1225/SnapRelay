#!/usr/bin/env bash
set -euo pipefail

# Official Gradle 9.5.0 SHA-256 checksums published at https://services.gradle.org/distributions/
EXPECTED_WRAPPER_JAR_SHA256="497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7"
EXPECTED_DIST_ZIP_SHA256="553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746"
EXPECTED_DIST_URL="https://services.gradle.org/distributions/gradle-9.5.0-bin.zip"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JAR="$ROOT/android/gradle/wrapper/gradle-wrapper.jar"
PROPS="$ROOT/android/gradle/wrapper/gradle-wrapper.properties"

ACTUAL_JAR="$(shasum -a 256 "$JAR" | awk '{print $1}')"
if [[ "$ACTUAL_JAR" != "$EXPECTED_WRAPPER_JAR_SHA256" ]]; then
  echo "ERROR: gradle-wrapper.jar SHA-256 mismatch!" >&2
  echo "  expected: $EXPECTED_WRAPPER_JAR_SHA256" >&2
  echo "  actual:   $ACTUAL_JAR" >&2
  exit 1
fi

python3 - "$PROPS" "$EXPECTED_DIST_ZIP_SHA256" "$EXPECTED_DIST_URL" <<'PY'
import re
import sys

props_path, expected_sha, expected_url = sys.argv[1:]
values = {}
with open(props_path, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        m = re.match(r"^([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if key in ("distributionSha256Sum", "distributionUrl"):
            if key in values:
                sys.exit(f"ERROR: duplicate {key} entry at line {lineno} in {props_path}")
            # Unescape Java properties colon escaping (https\:// -> https://)
            values[key] = val.replace(r"\:", ":").replace(r"\=", "=")

actual_sha = values.get("distributionSha256Sum", "")
if actual_sha != expected_sha:
    sys.exit(f"ERROR: distributionSha256Sum mismatch (got={actual_sha!r}, expected={expected_sha!r})")

actual_url = values.get("distributionUrl", "")
if actual_url != expected_url:
    sys.exit(f"ERROR: distributionUrl mismatch (got={actual_url!r}, expected={expected_url!r})")
PY

echo "GRADLE_WRAPPER_OK jar=$ACTUAL_JAR dist=$EXPECTED_DIST_ZIP_SHA256 url=$EXPECTED_DIST_URL"
