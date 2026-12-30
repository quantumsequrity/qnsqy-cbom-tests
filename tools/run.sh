#!/usr/bin/env bash
# run.sh NAME IMAGE small|all [TARGET]: everything for one Android version. The result lies in out/NAME.
set -euo pipefail
name=$1 image=$2 cases=$3 target=${4:-36}
out=out/$name
export PATH="$ANDROID_HOME/platform-tools:$PATH" # adb
mkdir -p "$out" app/src/main/res/raw

# shellcheck disable=SC2329 # trap calls it
finish() { # also after a failure: what helps to understand it
  status=$?
  set +e
  docker logs server > "$out/server.log" 2>&1
  timeout 60 adb logcat -d -v time '*:W' 2> /dev/null | tail -c 3000000 > "$out/logcat.txt"
  cp emulator-*.log crash-*.log sdk.log avd.log "$out/" 2> /dev/null
  exit "$status"
}
trap finish EXIT

echo "::group::Two test authorities, three certificates, the server"
bash tools/keys.sh keys
cp keys/file-ca.pem app/src/main/res/raw/file_ca.pem
docker run -d --name server --network host -v "$PWD/tools/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$PWD/keys:/keys:ro" -v "$PWD/$out:/out" "$NGINX" nginx -g 'daemon off;'
sleep 2
docker exec server nginx -V 2>&1 | grep -E 'version|OpenSSL'
echo "::endgroup::"

echo "::group::The app"
JAVA_HOME=$JAVA_HOME_21_X64 gradle --no-daemon --console=plain "-Ptarget=$target" :app:assembleDebug
ls -l app/build/outputs/apk/debug/
echo "::endgroup::"

echo "::group::The emulator"
bash tools/device.sh "$image" keys
echo "::endgroup::"

echo "::group::One connection after the other"
adb install -r -g app/build/outputs/apk/debug/app-debug.apk
complete=0
python3 tools/measure.py "$out" "$cases" || complete=1
echo "::endgroup::"

python3 tools/table.py "$out" > "$out/result.md"
cat "$out/result.md"
exit "$complete"
