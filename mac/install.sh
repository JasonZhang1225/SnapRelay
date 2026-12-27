#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ${1:-} == --built ]] || mac/build.sh
app="$HOME/Applications/SnapRelay.app"
label="gui/$(id -u)/dev.snaprelay.receiver"
mkdir -p "$HOME/Applications"
if [[ -e "$app" && "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" != dev.snaprelay.mac ]]; then
    echo "已有其他同名应用，安装已停止"; exit 1
fi
codesign --verify --strict .build/SnapRelay.app
loginOption=""
if [[ -d "$app" && ! -f "$HOME/Library/LaunchAgents/dev.snaprelay.receiver.plist" ]]; then
    loginOption="--session-only"
fi
if launchctl print "$label" >/dev/null 2>&1; then launchctl bootout "$label"; fi
if [[ -d "$app" ]]; then mv "$app" ".build/previous-$(date +%s).app"; fi
ditto .build/SnapRelay.app "$app"
# launchd executes the binary directly. Refresh the old bundle record before
# mDNSResponder checks the new version's Bonjour declarations.
register=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
if [[ -x "$register" ]]; then
    "$register" -f "$app" || echo "注册应用失败，局域网发现可能不可用" >&2
fi
# Only migrate the legacy executable built in this checkout.
for pid in $(pgrep -x SnapRelay || true); do
    if lsof -a -p "$pid" -d txt -Fn | grep -Fx "n$PWD/.build/SnapRelay" >/dev/null; then
        kill -TERM "$pid"
    fi
done
"$app/Contents/MacOS/SnapRelay" --install $loginOption
