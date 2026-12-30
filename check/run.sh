#!/usr/bin/env bash
# Builds the programs, side by side, and runs each of them on every case: run.sh WORK
# WORK/in holds the cases. WORK/out/PROGRAM/CASE gets what a program printed, CASE.rc its exit code.
# From the environment: HPKE_PQ and BORINGSSL (commits), and a Go 1.26 or newer, the first with crypto/hpke.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$1" && pwd)
mkdir -p "$work"/{out,log,own/testdata}
: > "$work/versions.txt"
export GOTOOLCHAIN=local
goroot=${GOROOT_1_26_X64:-$(go env GOROOT)}

each() { # PROGRAM: calls run_PROGRAM FILE OUT for every case. A program that stops is a result, not an error.
  mkdir -p "$work/out/$1"
  local file out rc
  for file in "$work"/in/*.json; do
    out=$work/out/$1/$(basename "$file" .json)
    rc=0
    "run_$1" "$file" "$out" || rc=$?
    echo "$rc" > "$out.rc"
  done
}

fetch() { # REPOSITORY COMMIT FOLDER
  git init -q "$3"
  git -C "$3" fetch -q --depth 1 "https://github.com/$1" "$2"
  git -C "$3" checkout -q FETCH_HEAD
}

run_go() { HPKE_FILE=$1 HPKE_OUT=$2 "$work/go-hpke" -test.run '^TestVectorFile$'; }
do_go() {
  cp -r "$goroot" "$work/go"
  cp "$here/crypto_hpke_test.go" "$work/go/src/crypto/hpke/p384_test.go"
  (cd "$work" && GOROOT=$work/go go/bin/go test -c -o go-hpke crypto/hpke)
  "$goroot/bin/go" version >> "$work/versions.txt"
  each go
  # Go's own test, as it is, with our files in place of its two: 12 vectors in base mode, 12 skipped.
  cp "$here/../p384.json" "$work/own/testdata/rfc9180.json"
  cp "$here/../p384-sha384.json" "$work/own/testdata/hpke-pq.json"
  (cd "$work/own" && "$work/go-hpke" -test.run '^TestVectors$' -test.v) > "$work/out/own-go.txt"
  [ "$(grep -c -e '--- PASS: TestVectors/[a-z0-9-]*/mode_0000_kem_0011' "$work/out/own-go.txt")" = 12 ]
}

run_circl() { "$work/circl" "$1" > "$2"; }
do_circl() {
  (cd "$here/circl" && "$goroot/bin/go" build -o "$work/circl" .)
  sed -n 's/^require \(github.*\)/\1/p' "$here/circl/go.mod" >> "$work/versions.txt"
  each circl
}

run_openssl() { docker run -i --rm --network none hpke-openssl < "${1%.json}.txt" > "$2"; }
do_openssl() {
  docker build -q -t hpke-openssl -f "$here/openssl.Containerfile" "$here"
  echo "OpenSSL, Debian 13, $(docker run --rm --entrypoint dpkg-query hpke-openssl -W libssl3t64)" >> "$work/versions.txt"
  each openssl
}

run_reference() { "$work/hpke-pq/reference-implementation/target/release/p384" "$1" > "$2"; }
do_reference() {
  fetch hpkewg/hpke-pq "$HPKE_PQ" "$work/hpke-pq"
  cd "$work/hpke-pq/reference-implementation"
  cp "$here/reference.rs" src/bin/p384.rs
  cargo build -q --release --locked --bin p384 --bin verify-test-vectors
  echo "hpkewg/hpke-pq $HPKE_PQ, $(rustc --version)" >> "$work/versions.txt"
  each reference
  # Its own verifier, as it is. For P-384 it knows HKDF-SHA384 and not the other two.
  target/release/verify-test-vectors < "$here/../p384-sha384.json" > "$work/out/own-reference.txt"
  grep -q 'Passed: 8$' "$work/out/own-reference.txt"
}

run_boringssl() { # its own script makes its own form of the file, its own test reads it
  local count result=failed
  cp "$1" "$work/own/test-vectors.json"
  (cd "$work/own" && python3 -I "$work/boringssl/crypto/hpke/translate_test_vectors.py")
  cp "$work/own/hpke_test_vectors.txt" "$work/boringssl/crypto/hpke/hpke_test_vectors_p384.txt"
  count=$(grep -c '^mode = ' "$work/own/hpke_test_vectors.txt" || true)
  if (cd "$work/boringssl" && build/crypto_test --gtest_filter=HPKETest.VerifyTestVectorsP384) > "$2.log" 2>&1 \
    && grep -q '^\[  PASSED  \] 1 test\.' "$2.log"; then result=passed; fi
  echo "$count $result" > "$2"
}
do_boringssl() {
  fetch google/boringssl "$BORINGSSL" "$work/boringssl"
  cmake -GNinja -B "$work/boringssl/build" -S "$work/boringssl" -DCMAKE_BUILD_TYPE=Release
  ninja -C "$work/boringssl/build" crypto_test
  cp "$work/boringssl/crypto/hpke/test-vectors-pq.json" "$work/own/"
  echo "google/boringssl $BORINGSSL" >> "$work/versions.txt"
  each boringssl
}

declare -A job
for program in go circl openssl reference boringssl; do
  "do_$program" > "$work/log/$program.txt" 2>&1 &
  job[$program]=$!
done
failed=0
for program in "${!job[@]}"; do
  wait "${job[$program]}" || { failed=1; echo "$program:"; tail -15 "$work/log/$program.txt"; }
done
exit "$failed"
