#!/bin/sh
# Chrome without a screen and with a new profile. Every name except localhost stays unknown to it. Argument: port
profile=$(mktemp -d)
timeout 45 google-chrome --headless=new --no-sandbox --disable-gpu --no-first-run --disable-background-networking --disable-component-update \
    --disable-sync --ignore-certificate-errors --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost" --user-data-dir="$profile" \
    --dump-dom "https://localhost:$1/" 2>/dev/null | wc -c >"$profile.bytes"
bytes=$(cat "$profile.bytes")
rm -rf "$profile" "$profile.bytes"
echo "bytes of the page: $bytes"
[ "$bytes" -gt 100 ]
