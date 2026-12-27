#!/bin/bash
set -eu
d(){ adb -s "$1" shell "$2"; }
serial=$1
d "$serial" 'dumpsys window | grep "mCurrentFocus=.*dev.snaprelay"' || exit 1
d "$serial" 'CLASSPATH=/data/local/tmp/snaprelay-probe.dex app_process /system/bin SnapProbe 6500' &
pid=$!
sleep .7
d "$serial" 'echo $(date +%s%3N) TRIGGER; input keyevent KEYCODE_SYSRQ'
if [[ ${2:-} == swipe ]]; then
  d "$serial" 'sleep .6; echo $(date +%s%3N) SWIPE; input swipe 2800 300 2800 0 85'
else
  d "$serial" 'sleep .45; dumpsys window windows | grep "Window #.*ScreenshotAnimation" | head -1'
fi
wait "$pid"
