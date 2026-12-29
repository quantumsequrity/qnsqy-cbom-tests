#!/usr/bin/env bash
# One part of the third look: in each image of live.tsv a TLS handshake with its
# own OpenSSL library and its own defaults (probe/probe.c), without a network.
set -uo pipefail
part=$1; mkdir -p out/live; here=$PWD
timeout 300 docker run --rm -v "$here/probe:/p" debian:11 sh -c 'apt-get -qq update >/dev/null && apt-get -qq install -y gcc libc6-dev >/dev/null 2>&1 && gcc -O1 -Wall -Wno-unused -o /p/glibc /p/probe.c -ldl' || exit 1
timeout 300 docker run --rm -v "$here/probe:/p" alpine:3.18 sh -c 'apk add -q gcc musl-dev && gcc -O1 -Wall -Wno-unused -o /p/musl /p/probe.c' || exit 1
i=-1; bad=0
while IFS=$'\t' read -r name digest libs; do
  i=$((i+1)); [ $((i % 20)) -eq "$part" ] || continue
  ref=""
  for try in "docker.io/library/$name@$digest" "public.ecr.aws/docker/library/$name@$digest" "mirror.gcr.io/library/$name@$digest"; do
    for n in 1 2; do timeout 600 docker pull -q --platform linux/amd64 "$try" >/dev/null 2>&1 && { ref=$try; break 2; }; sleep 5; done
  done
  [ -n "$ref" ] || { echo "$name: not pulled"; bad=1; continue; }
  : > "out/live/$name.jsonl"
  for lib in ${libs//,/ }; do
    ssl=${lib/libcrypto/libssl}
    for kind in glibc musl; do
      line=$(timeout 60 docker run --rm --platform linux/amd64 --network none --user 0 --cap-drop ALL --read-only -v "$here/probe:/qprobe:ro" -e LD_LIBRARY_PATH="$(dirname "$lib")" --entrypoint "/qprobe/$kind" "$ref" "$lib" "$ssl" 2>"out/live/$name.$kind.err"); rc=$?
      [ -n "$line" ] && break
    done
    python3 - "$lib" "$kind" "$rc" "$line" >> "out/live/$name.jsonl" <<'PY'
import json, sys
lib, kind, rc, line = sys.argv[1:]
print(json.dumps({"lib": lib, "kind": kind, "rc": int(rc), "result": json.loads(line) if line else None}))
PY
  done
  echo "$name done"
  docker image rm -f "$ref" >/dev/null 2>&1
done < live.tsv
tar -C out -czf out/live.tar.gz live
openssl enc -aes-256-ctr -pbkdf2 -iter 200000 -salt -pass env:STUDY_KEY -in out/live.tar.gz -out out/live.enc && rm -rf out/live.tar.gz out/live
exit $bad
