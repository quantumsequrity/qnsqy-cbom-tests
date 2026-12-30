#!/usr/bin/env bash
# Usage, in packages/bruno-requests: run.sh before|after
# Every way to the server, then the unit tests of the package, both with Electron as Node: the TLS library of the app.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
CLIENT=$(node -p "require('electron')")
export CLIENT
status=0
cp "$here/paths.spec.ts" src/utils/
node "$here/paths.mjs" "$1" || status=$?
rm src/utils/paths.spec.ts
ELECTRON_RUN_AS_NODE=1 "$CLIENT" "$JEST" --json --outputFile="$UNIT/$1.json" > /dev/null 2> "$UNIT/$1.log" || true
tail -n 5 "$UNIT/$1.log"
[ "$1" = before ] || exit "$status"
