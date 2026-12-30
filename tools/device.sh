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
# Some versions of avdmanager write target=android-0 for a name such as android-37.0. The emulator then takes the device for a very old one and
# leaves out what Android 17 needs to read its own screen: each picture, each preview of an app that closes, ends in a crash of Android.
version=$(cut -d ';' -f 2 <<< "$image" | grep -o -E '^android-[0-9.]+')
sed -i "s/^target=android-0\$/target=$version/" "$ANDROID_AVD_HOME/probe.ini"
grep '^target=' "$ANDROID_AVD_HOME/probe.ini"
if grep -q -x 'target=android-0' "$ANDROID_AVD_HOME/probe.ini"; then echo 'the emulator would not know its Android version'; exit 1; fi
# hw.mainKeys: real keys, so that Android draws no bar for them at the bottom of the screen
config=$ANDROID_AVD_HOME/probe.avd/config.ini
sed -i -E '/^(hw\.ramSize|hw\.cpu\.ncore|disk\.dataPartition\.size|hw\.keyboard|hw\.mainKeys) *=/d' "$config"
printf 'hw.ramSize=4096\nhw.cpu.ncore=4\ndisk.dataPartition.size=6144M\nhw.keyboard=yes\nhw.mainKeys=yes\n' >> "$config"
LD_LIBRARY_PATH="$ANDROID_HOME/emulator/lib64:$ANDROID_HOME/emulator/lib64/qt/lib" ldd "$ANDROID_HOME/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless" | grep 'not found' || true
"$ANDROID_HOME/emulator/emulator" -version > version.log 2>&1 || true
grep -m 1 'version' version.log || cat version.log

pid_of() { timeout 10 adb shell pidof "$1" 2> /dev/null | tr -d '\r'; }
boot() { # GRAPHICS: true when Android has started and is still the same one 45 seconds later
  nohup "$ANDROID_HOME/emulator/emulator" -avd probe -wipe-data -no-window -gpu "$1" -no-snapshot -no-audio -no-boot-anim \
    -camera-back none -camera-front none > "emulator-$1.log" 2>&1 &
  emulator=$!
  for ((second = 0; ; second += 5)); do
    if [ "$(timeout 10 adb shell getprop sys.boot_completed 2> /dev/null | tr -d '\r')" = 1 ]; then break; fi
    if ! kill -0 "$emulator" 2> /dev/null; then echo "the emulator has ended"; tail -20 "emulator-$1.log"; return 1; fi
    if [ "$second" -ge 600 ]; then echo "not started after ten minutes"; tail -20 "emulator-$1.log"; return 1; fi
    sleep 5
  done
  echo "started after about $second seconds, graphics: $1"
  # No bar at the bottom of the screen: Android 17 reads the colors under it all the time
  timeout 20 adb shell cmd overlay enable-exclusive --category com.android.internal.systemui.navbar.threebutton || true
  before="$(pid_of system_server) $(pid_of surfaceflinger)"
  timeout 20 adb shell input keyevent HOME || true
  sleep 45
  timeout 60 adb exec-out screencap -p > screen.png || true
  after="$(pid_of system_server) $(pid_of surfaceflinger)"
  echo "processes of the system: $before, 45 seconds later: $after"
  if grep -a 'Assertion failed' screen.png; then return 1; fi
  echo "a picture of the screen is a file of the kind: $(head -c 4 screen.png | tail -c 3)"
  [ "$before" = "$after" ] && [ "${#after}" -gt 3 ]
}

adb start-server > /dev/null 2>&1
stays=0
for graphics in swiftshader_indirect swangle_indirect auto; do
  if boot "$graphics"; then stays=1; break; fi
  echo "Android does not stay up with the graphics $graphics"
  timeout 60 adb logcat -d -b crash 2> /dev/null | tail -40 > "crash-$graphics.log" || true
  kill "$emulator" 2> /dev/null || true
  for _ in {1..30}; do kill -0 "$emulator" 2> /dev/null || break; sleep 1; done
  kill -9 "$emulator" 2> /dev/null || true
  sleep 5
done
if [ "$stays" != 1 ]; then exit 1; fi

# In the first seconds the connection is lost now and then
is_root() { [ "$(timeout 10 adb shell id -u 2> /dev/null | tr -d '\r')" = 0 ]; }
for ((second = 0; ; second += 3)); do
  if is_root; then break; fi
  if [ "$second" -ge 120 ]; then echo 'no root after two minutes'; exit 1; fi
  timeout 10 adb root || true
  sleep 3
done
store=/data/misc/user/0/cacerts-added
file=$(openssl x509 -subject_hash_old -noout -in "$keys/user-ca.pem").0
adb shell mkdir -p "$store"
adb push "$keys/user-ca.pem" "$store/$file" > /dev/null
adb shell "chown -R system:system $store; chmod 755 $store; chmod 644 $store/$file; restorecon -R $store; ls -lZ $store"
adb shell settings put global window_animation_scale 0
until adb shell pm path android > /dev/null 2>&1; do sleep 2; done
