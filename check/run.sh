#!/usr/bin/env bash
# Builds the two programs and runs them on every case: run.sh WORK
# WORK/in holds the cases. WORK/out/PROGRAM/CASE gets what a program printed, CASE.ok when it ended without an error.
# Needs docker and a Go 1.24 or newer, the first with crypto/hkdf.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$1" && pwd)
mkdir -p "$work"/out/{go,openssl}
export GOTOOLCHAIN=local
go=${GOROOT_1_26_X64:-$(go env GOROOT)}/bin/go

(cd "$here/go" && "$go" build -o "$work/go-check" .)
docker build -q -t spake2-openssl -f "$here/openssl.Containerfile" "$here"
{
  "$go" version
  sed -n 's/^\t\(.*\)$/\1/p' "$here/go/go.mod" | grep -v indirect
  echo "OpenSSL, Debian 13, $(docker run --rm --entrypoint dpkg-query spake2-openssl -W libssl3t64)"
} > "$work/versions.txt"

for file in "$work"/in/*.json; do
  case=$(basename "$file" .json)
  if "$work/go-check" "$file" > "$work/out/go/$case"; then touch "$work/out/go/$case.ok"; fi
  if docker run -i --rm --network none spake2-openssl < "${file%.json}.txt" > "$work/out/openssl/$case"; then
    touch "$work/out/openssl/$case.ok"
  fi
done
