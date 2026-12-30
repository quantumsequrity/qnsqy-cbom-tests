#!/usr/bin/env bash
# build.sh jellyfin|floccus: the public source at one commit, built as it is (apks/APP/source.apk) and with the line of patches/ (apks/APP/line.apk)
set -euo pipefail
app=$1
export JAVA_HOME=$JAVA_HOME_21_X64
here=$PWD
mkdir -p source "apks/$app"

source_at() { # REPOSITORY COMMIT
  git init -q "source/$app"
  git -C "source/$app" fetch -q --depth 1 "$1" "$2"
  git -C "source/$app" -c advice.detachedHead=false checkout -q FETCH_HEAD
  git -C "source/$app" log -1 --format='%H %cs %s'
}
keep() { # NAME FOLDER: the one APK that this build has made
  mapfile -t found < <(find "$2" -name '*.apk')
  if [ "${#found[@]}" != 1 ]; then echo "expected one APK, found: ${found[*]}"; exit 1; fi
  cp "${found[0]}" "$here/apks/$app/$1.apk"
}

case $app in
  jellyfin)
    source_at https://github.com/jellyfin/jellyfin-android 750ec57c82327b5b6564cde15356b59541a3b779
    cd "source/$app"
    build() { ./gradlew --console=plain :app:assembleProprietaryDebug; } # the variant of Google Play
    apks=app/build/outputs/apk
    ;;
  floccus)
    source_at https://github.com/floccusaddon/floccus 6ad53329167de314a2eef3ca5428cfd25ac998c9
    cd "source/$app"
    node --version
    npm ci --no-audit --no-fund
    npm run build
    chmod +x android/gradlew
    build() { (cd android && ./gradlew --console=plain assembleDebug); }
    apks=android/app/build/outputs/apk
    ;;
  *) echo "no such app: $app"; exit 1 ;;
esac

build
keep source "$apks"
git apply --verbose "$here/patches/$app.patch"
build
keep line "$apks"
cd "$here"
ls -l "apks/$app"
sha256sum "apks/$app"/*.apk
if cmp -s "apks/$app/source.apk" "apks/$app/line.apk"; then echo 'both builds are the same file'; exit 1; fi
