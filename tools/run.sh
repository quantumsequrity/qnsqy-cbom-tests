#!/usr/bin/env bash
# run.sh NAME IMAGE: both apps on one Android version, with apks/ from build.sh. The result lies in out/NAME.
set -euo pipefail
name=$1 image=$2
out=out/$name
export PATH="$ANDROID_HOME/platform-tools:$PATH" # adb
mkdir -p "$out" files/18443 files/18444 files/18445
chmod -R a+rwX files

# shellcheck disable=SC2329 # trap calls it
finish() { # also after a failure: what helps to understand it
  status=$?
  set +e
  docker logs server > "$out/server.log" 2>&1
  docker logs jellyfin 2>&1 | tail -c 300000 > "$out/jellyfin.log"
  timeout 60 adb logcat -d -v time '*:W' 2> /dev/null | tail -c 1000000 > "$out/logcat.txt"
  cp emulator-*.log crash-*.log sdk.log avd.log "$out/" 2> /dev/null
  exit "$status"
}
trap finish EXIT

echo "::group::The servers"
bash tools/keys.sh keys
docker network create --internal --subnet 172.30.0.0/24 inside > /dev/null # no way out for the server of the trial
docker run -d --name jellyfin --network inside --ip 172.30.0.2 "$JELLYFIN" > /dev/null
docker run -d --name server --network host -v "$PWD/tools/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$PWD/tools/places.conf:/etc/nginx/places.conf:ro" \
  -v "$PWD/keys:/keys:ro" -v "$PWD/files:/files" -v "$PWD/$out:/out" \
  "$NGINX" nginx -g 'daemon off;' > /dev/null
for ((second = 0; ; second += 2)); do
  if curl -s -m 5 http://172.30.0.2:8096/System/Info/Public | tee "$out/jellyfin-server.json" | grep '"Version"'; then break; fi
  if [ "$second" -ge 180 ]; then echo 'the Jellyfin server does not answer'; docker logs jellyfin | tail -30; exit 1; fi
  sleep 2
done
echo
docker exec server nginx -V 2>&1 | grep -E 'version|OpenSSL'
echo "::endgroup::"

echo "::group::The emulator"
bash tools/device.sh "$image" keys
reaches() { adb shell "toybox nc -w 5 -q 1 $1 $2 < /dev/null > /dev/null 2>&1"; }
# Android asks a server outside whether the network is good, and apps get the answer. Without that question the network counts as good.
adb shell 'settings put global captive_portal_mode 0; svc wifi disable; svc data disable; sleep 3; svc wifi enable; svc data enable'
for ((second = 0; ; second += 3)); do
  if reaches 10.0.2.2 18443; then break; fi
  if [ "$second" -ge 90 ]; then echo 'the emulator does not reach this machine'; exit 1; fi
  sleep 3
done
adb shell 'iptables -I OUTPUT ! -o lo ! -d 10.0.2.2 -j REJECT && ip6tables -I OUTPUT ! -o lo -j REJECT'
reaches 10.0.2.2 18443 || { echo 'the emulator does not reach this machine any more'; exit 1; }
if reaches 1.1.1.1 443; then echo 'the emulator still reaches the internet'; exit 1; fi
echo 'the emulator reaches this machine and nothing else'
adb shell settings put global hide_error_dialogs 1
adb shell dumpsys connectivity > connectivity.log
grep -m 2 -o 'Capabilities: [A-Z_&0-9]*' connectivity.log || true
echo "::endgroup::"

complete=0
python3 tools/apps.py "$out" || complete=1
python3 tools/table.py "$out" > "$out/result.md"
cat "$out/result.md"
exit "$complete"
