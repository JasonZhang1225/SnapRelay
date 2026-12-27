#!/bin/bash
set -eu
sdk=${ANDROID_HOME:-$HOME/Library/Android/sdk}
mkdir -p .build/probe
javac --release 11 -cp "$sdk/platforms/android-36/android.jar" -d .build/probe tests/probe/SnapProbe.java
"$sdk/build-tools/36.0.0/d8" --min-api 30 --lib "$sdk/platforms/android-36/android.jar" --output .build/probe .build/probe/*.class
adb -s "$1" push .build/probe/classes.dex /data/local/tmp/snaprelay-probe.dex
adb -s "$1" shell chmod 444 /data/local/tmp/snaprelay-probe.dex
