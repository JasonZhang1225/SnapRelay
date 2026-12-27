#!/bin/bash
# Pair a fresh debug installation over an already authorized ADB connection.
# Uses pinned TLS on port 18766 (legacy plaintext port 18765 is retired).
set -eu
target=${1:?Usage: ./pair.sh DEVICE_SERIAL}
cd "$(dirname "$0")"
lan=$(./lan.sh)
pin=$(shasum -a 256 "$HOME/.snaprelay/lan.der" | cut -d" " -f1)
ip=$(tailscale ip -4 | head -1)
token=$(cat "$HOME/.snaprelay/token")
[[ "$token" =~ ^[0-9a-f]{64}$ && "$pin" =~ ^[0-9a-f]{64}$ && -n "$ip" ]]
adb -s "$target" shell am force-stop dev.snaprelay
printf '<map><string name="ip">%s</string><string name="port">18766</string><string name="token">%s</string><string name="lan">%s</string><string name="lanPort">18766</string><string name="pin">%s</string></map>\n' "$ip" "$token" "$lan" "$pin" |
  adb -s "$target" shell -T "run-as dev.snaprelay sh -c 'umask 077; mkdir -p shared_prefs && cat > shared_prefs/relay.xml'"
adb -s "$target" shell am start -W -n dev.snaprelay/.MainActivity
