#!/usr/bin/env bash
# device.sh IMAGE KEYS: starts an emulator with this system image and adds the test authority the way Android stores one that the user adds.
# IMAGE is a name of sdkmanager, for example "system-images;android-30;google_apis;x86_64".
set -euo pipefail
image=$1
keys=$2
export ANDROID_USER_HOME="$HOME/.android" ANDROID_AVD_HOME="$HOME/.android/avd"
export PATH="$ANDROID_HOME/platform-tools:$PATH" # adb
mkdir -p "$ANDROID_AVD_HOME"
tools=$ANDROID_HOME/cmdline-tools/latest/bin

# The machine has KVM, but not for everybody
echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm4all.rules > /dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm

# The emulator needs the sound library even without sound
sudo apt-get update -qq
sudo apt-get install -y -qq libpulse0 > /dev/null

# An older sdkmanager does not know names such as android-37.0, then its newest version is needed
"$tools/sdkmanager" --list > list.log 2>&1 || true
if ! grep -qF "$image " list.log; then
  echo "this sdkmanager does not list $image, getting the newest one"
  yes | "$tools/sdkmanager" "cmdline-tools;latest" > /dev/null 2>&1 || true
  tools=$(find "$ANDROID_HOME/cmdline-tools" -maxdepth 1 -name 'latest*' | sort -V | tail -1)/bin
fi
(yes 2> /dev/null || true) | "$tools/sdkmanager" emulator platform-tools "$image" > sdk.log 2>&1 || { tail -20 sdk.log; exit 1; }
df -h / | tail -1

echo no | "$tools/avdmanager" create avd --force --name probe --package "$image" --device pixel_5 > avd.log 2>&1 || { cat avd.log; exit 1; }
printf 'hw.ramSize=4096\nhw.cpu.ncore=4\ndisk.dataPartition.size=6144M\nhw.keyboard=yes\n' >> "$ANDROID_AVD_HOME/probe.avd/config.ini"
LD_LIBRARY_PATH="$ANDROID_HOME/emulator/lib64:$ANDROID_HOME/emulator/lib64/qt/lib" ldd "$ANDROID_HOME/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless" | grep 'not found' || true
"$ANDROID_HOME/emulator/emulator" -version > version.log 2>&1 || true
grep -m 1 'version' version.log || cat version.log
nohup "$ANDROID_HOME/emulator/emulator" -avd probe -no-window -gpu swiftshader_indirect -no-snapshot -no-audio -no-boot-anim \
  -camera-back none -camera-front none > emulator.log 2>&1 &
emulator=$!

adb start-server > /dev/null 2>&1
for ((second = 0; ; second += 5)); do
  if [ "$(timeout 10 adb shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = 1 ]; then break; fi
  if ! kill -0 "$emulator" 2> /dev/null; then echo "the emulator has ended"; tail -40 emulator.log; exit 1; fi
  if [ "$second" -ge 900 ]; then echo "not started after 15 minutes"; tail -40 emulator.log; exit 1; fi
  sleep 5
done
echo "started after about $second seconds"

adb root
for ((second = 0; second < 60; second++)); do
  if [ "$(timeout 10 adb shell id -u 2> /dev/null | tr -d '\r')" = 0 ]; then break; fi
  sleep 1
done
store=/data/misc/user/0/cacerts-added
file=$(openssl x509 -subject_hash_old -noout -in "$keys/user-ca.pem").0
adb shell mkdir -p "$store"
adb push "$keys/user-ca.pem" "$store/$file" > /dev/null
adb shell "chown -R system:system $store; chmod 755 $store; chmod 644 $store/$file; restorecon -R $store; ls -lZ $store"
adb shell settings put global window_animation_scale 0
until adb shell pm path android > /dev/null 2>&1; do sleep 2; done
