#!/bin/sh
# Builds the program "openssl" four times into FOLDER:
#   openssl-A  master at the base of the pull request
#   openssl-B  the pull request
#   openssl-C  the pull request with the list that its review proposes (list-c.patch, one definition)
#   openssl-D  pull request 34847, which starts at a newer master
# build.sh linux|windows|macos FOLDER [more options for Configure]
set -eu
BASE=cc59d184b7afbaf6c19afa975d33222b668a69e7
HEAD=3acb3c4a181cbc0bd64a041cc7c7c7a3ba7422b7 # https://github.com/openssl/openssl/pull/34804
NEXT=3ba24f7df9a795d7b2e0ddcf5eff0cd5b6652a99 # https://github.com/openssl/openssl/pull/34847
here=$(cd "$(dirname "$0")" && pwd)
system=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
shift 2
exe=
case $system in
linux) target="linux-x86_64" ;;
windows) target="mingw64 --cross-compile-prefix=x86_64-w64-mingw32- -static" exe=.exe ;;
macos) target="darwin64-arm64-cc -mmacosx-version-min=15.0" ;;
esac
cores=$(getconf _NPROCESSORS_ONLN)

build() { # name, the part of the list that only this one has
    sleep 2 # an old make compares whole seconds
    touch ssl/t1_lib.c
    make -j"$cores" build_programs >make.log 2>&1 || { tail -50 make.log; exit 1; }
    cp "apps/openssl$exe" "$out/openssl-$1$exe"
    LC_ALL=C grep -aqF "?curveSM2MLKEM768 / $2 / " "$out/openssl-$1$exe" || { echo "openssl-$1 does not have its list"; exit 1; }
    echo "built $1: $(git log -1 --format='%H %cs %s')"
}

source=$(mktemp -d)
cd "$source"
git init -q .
git fetch -q --depth 2 https://github.com/openssl/openssl "$BASE" "$HEAD" "$NEXT"
[ "$(git rev-parse "$HEAD^")" = "$BASE" ] || { echo "the pull request does not start at $BASE"; exit 1; }
git checkout -q "$BASE"
# shellcheck disable=SC2086
./Configure $target no-shared no-tests no-docs enable-ssl-trace "$@" >configure.log
build A '?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1'
echo "what the pull request changes outside of tests and documents:"
git diff --stat "$BASE" "$HEAD" -- . ':!test' ':!doc' ':!*.md'
git checkout -q "$HEAD"
build B '?*secp384r1:?X448:?secp521r1 / ?*X25519:?secp256r1'
git apply "$here/list-c.patch"
git diff
build C '?*secp384r1:?X25519:?secp256r1:?X448:?secp521r1'
git checkout -q ssl/t1_lib.c
echo "what the second pull request and its newer base change outside of tests and documents:"
git diff --stat "$BASE" "$NEXT^" -- . ':!test' ':!doc' ':!*.md'
git diff --stat "$NEXT^" "$NEXT" -- . ':!test' ':!doc' ':!*.md'
git checkout -q "$NEXT"
build D '?*X25519:?secp256r1:?X448:?secp384r1:?secp521r1'
cd "$out"
rm -rf "$source"
ls -l
