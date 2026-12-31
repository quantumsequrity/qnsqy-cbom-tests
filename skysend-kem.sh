#!/bin/bash
# SkySend plans a new suite for file requests with MLKEM1024-P384 of draft-ietf-hpke-pq (issue 188). Does the library
# that it already uses give the values of the draft in browsers, in Node.js and in Bun?
#
#   bash skysend-kem.sh        needs docker, or ENGINE=podman; loads about 1.2 GB of images
#
# skysend-kem.mjs holds the 15 cases. This script runs them in five places and counts the lines.
set -u
: "${ENGINE:=docker}"
# Each image by digest, each version as SkySend has it at 1325d0b3cff570dc24206b8ad37fd125974dec9c.
BROWSERS=mcr.microsoft.com/playwright@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199   # v1.66.1-noble (pnpm-lock.yaml)
NODE=docker.io/library/node@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f   # 24.24.0-alpine (Dockerfile: node:24-alpine)
BUN=docker.io/oven/bun@sha256:14a223fa35747ec728bce300ef85888bc5f7958164d15bbba6a54b22b52a3288   # 1.4.3-slim (.bun-version)
# The vectors of draft-ietf-hpke-pq-05, from the repository of the draft.
VECTORS=https://raw.githubusercontent.com/hpkewg/hpke-pq/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json
VECTORS_SHA256=35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c
PLANNED=75   # 15 cases in 5 places

here=$(cd "$(dirname "$0")" && pwd)
D=$(mktemp -d); chmod 755 "$D"
# With docker the packages belong to root, so a container takes them away again.
trap '$ENGINE run --rm -v "$D:/trial:z" "$NODE" rm -rf /trial/node_modules 2>/dev/null; rm -rf "$D"' EXIT
cp "$here/package.json" "$here/package-lock.json" "$here/skysend-kem.mjs" "$D/" || exit 1
curl -fsSL --retry 3 -o "$D/vectors.json" "$VECTORS" || exit 1
echo "$VECTORS_SHA256  $D/vectors.json" | sha256sum -c --quiet || exit 1
echo "NOTE vectors: $VECTORS"
# npm compares every package with its digest in package-lock.json.
$ENGINE run --rm -v "$D:/trial:z" -w /trial "$NODE" npm ci --ignore-scripts --no-audit --no-fund --no-update-notifier || exit 1
$ENGINE run --rm --network none -v "$D:/trial:ro,z" -w /trial "$NODE" npm ls --all --no-update-notifier

run() { $ENGINE run --rm --init --network none --shm-size 1g -v "$D:/trial:ro,z" -w /trial "$@" 2>&1 | tee -a "$D/out.txt"; }
run "$BROWSERS" node skysend-kem.mjs vectors.json chromium firefox webkit
run "$NODE" node skysend-kem.mjs vectors.json here
run "$BUN" bun skysend-kem.mjs vectors.json here

measured=$(grep -c '^CASE ' "$D/out.txt"); ok=$(grep -c '^CASE ok ' "$D/out.txt")
echo; echo "planned $PLANNED, measured $measured, as expected $ok"
[ "$measured" = "$PLANNED" ] && [ "$ok" = "$PLANNED" ]
