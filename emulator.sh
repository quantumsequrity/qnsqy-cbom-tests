#!/usr/bin/env bash
# Starts an Android emulator without a window and waits until it is ready.
# usage: emulator.sh API-LEVEL
set -euo pipefail
image="system-images;android-$1;google_apis;x86_64"
tools="$ANDROID_HOME/cmdline-tools/latest/bin"
export ANDROID_AVD_HOME="$HOME/.android/avd"
mkdir -p "$ANDROID_AVD_HOME" out
for attempt in 1 2 3; do
  "$tools/sdkmanager" emulator platform-tools "$image" < <(yes) > out/sdk.txt 2>&1 && break
  [ "$attempt" = 3 ] && { tail -20 out/sdk.txt; exit 1; }
  sleep 10
done
echo no | "$tools/avdmanager" create avd --force --name trial --package "$image" --device pixel > /dev/null
sed -i 's/^disk\.dataPartition\.size=.*/disk.dataPartition.size=4G/' "$ANDROID_AVD_HOME/trial.avd/config.ini"
sudo chmod 666 /dev/kvm
nohup "$ANDROID_HOME/emulator/emulator" -avd trial -no-window -gpu swiftshader_indirect -no-snapshot -noaudio -no-boot-anim -cores 4 -memory 4096 > out/emulator.txt 2>&1 &
adb="$ANDROID_HOME/platform-tools/adb"
timeout 420 bash -c '"$0" wait-for-device; until [ "$("$0" shell getprop sys.boot_completed 2>/dev/null | tr -d "\r")" = 1 ]; do sleep 3; done' "$adb" || { tail -30 out/emulator.txt; exit 1; }
for setting in window_animation_scale transition_animation_scale animator_duration_scale verifier_verify_adb_installs package_verifier_enable; do
  "$adb" shell settings put global $setting 0
done
"$adb" shell settings put global hide_error_dialogs 1
"$adb" shell svc power stayon true
"$adb" shell input keyevent 82
"$adb" shell 'echo "Android $(getprop ro.build.version.release), API $(getprop ro.build.version.sdk), $(getprop ro.product.cpu.abi)"'
