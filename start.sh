#!/bin/bash
set -eu
cd "$(dirname "$0")"
app="$HOME/Applications/SnapRelay.app"
if [[ ! -x "$app/Contents/MacOS/SnapRelay" ]]; then
  exec mac/install.sh
fi
open "$app"
