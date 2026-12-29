#!/usr/bin/env bash
# The images whose OpenSSL can do the hybrid and whose settings leave it out:
# the step that the makers of these systems describe, as a line of a Dockerfile,
# and then the handshake again.
set -uo pipefail
here=$PWD; mkdir -p out/switch
timeout 300 docker run --rm -v "$here/probe:/p" debian:12 sh -c 'apt-get -qq update >/dev/null && apt-get -qq install -y gcc libc6-dev >/dev/null && gcc -O1 -Wall -Wno-unused -o /p/glibc /p/probe.c -ldl' || exit 1
while IFS=$'\t' read -r name digest lib; do
  ref=""
  for try in "docker.io/library/$name@$digest" "public.ecr.aws/docker/library/$name@$digest" "mirror.gcr.io/library/$name@$digest"; do
    for _ in 1 2; do timeout 600 docker pull -q --platform linux/amd64 "$try" >/dev/null 2>&1 && { ref=$try; break 2; }; sleep 5; done
  done
  { echo "== $name"; [ -n "$ref" ] || { echo "not pulled"; continue; }
    d=$(mktemp -d)
    printf 'FROM %s\nUSER 0\nRUN if command -v dnf; then dnf -y install crypto-policies-scripts; else microdnf -y install crypto-policies-scripts; fi && update-crypto-policies --set DEFAULT:PQ && update-crypto-policies --show\n' "$ref" > "$d/Dockerfile"
    timeout 600 docker build --progress=plain -t "try-$name" "$d" > "$d/log" 2>&1; echo "build $?"; grep -v '^$' "$d/log" | tail -12
    docker run --rm --network none --user 0 --entrypoint /bin/sh "try-$name" -c 'cat /etc/crypto-policies/config; grep -i groups /etc/crypto-policies/back-ends/opensslcnf.config; ls /usr/bin/dnf /usr/bin/microdnf /usr/bin/yum 2>/dev/null'
    timeout 60 docker run --rm --network none -v "$here/probe:/qprobe:ro" -e LD_LIBRARY_PATH="$(dirname "$lib")" --entrypoint /qprobe/glibc "try-$name" "$(dirname "$lib")/libcrypto.so.3" "$(dirname "$lib")/libssl.so.3"; echo "probe $?"
  } > "out/switch/$name.txt" 2>&1
  echo "$name done"
  docker image rm -f "$ref" "try-$name" >/dev/null 2>&1
done < live.tsv
tar -C out -czf out/switch.tar.gz switch
openssl enc -aes-256-ctr -pbkdf2 -iter 200000 -salt -pass env:STUDY_KEY -in out/switch.tar.gz -out out/switch.enc && rm -rf out/switch.tar.gz out/switch
