#!/usr/bin/env bash
set -euo pipefail

# Official Gradle 9.5.0 SHA-256 checksums published at https://services.gradle.org/distributions/
EXPECTED_WRAPPER_JAR_SHA256="497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7"
EXPECTED_DIST_ZIP_SHA256="553c78f50dafcd54d65b9a444649057857469edf836431389695608536d6b746"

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

if ! grep -Fq "distributionSha256Sum=$EXPECTED_DIST_ZIP_SHA256" "$PROPS"; then
  echo "ERROR: distributionSha256Sum missing or mismatched in $PROPS" >&2
  exit 1
fi

echo "GRADLE_WRAPPER_OK jar=$ACTUAL_JAR dist=$EXPECTED_DIST_ZIP_SHA256"
