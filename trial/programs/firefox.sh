#!/bin/sh
# Firefox without a screen, with a new profile that trusts the certificate of the trial. Everything except localhost goes to a closed port.
# Argument: port. FIREFOX: another program than the one of the machine
profile=$(mktemp -d)
certutil -N -d "sql:$profile" --empty-password
certutil -A -d "sql:$profile" -n trial -t C,, -i "$CERTS/ca.pem"
cat >"$profile/user.js" <<'END'
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", 9);
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", 9);
user_pref("network.proxy.no_proxies_on", "localhost");
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
END
timeout 45 "${FIREFOX:-firefox}" --headless --no-remote --profile "$profile" --screenshot "$profile/page.png" "https://localhost:$1/" 2>&1 | tail -3
bytes=$(wc -c <"$profile/page.png" 2>/dev/null || echo 0)
rm -rf "$profile"
echo "bytes of the picture: $bytes"
[ "$bytes" -gt 100 ]
