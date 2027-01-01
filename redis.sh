#!/bin/bash
# The TLS part of the page in pull request redis/docs 4848, asked on a real server: which of its lists start, and what does its check command print?
# redis.sh image 8.12.2 | redis.sh trixie unstable | redis.sh bookworm 8.12.2     (trixie has OpenSSL 3.5, bookworm has OpenSSL 3.0)
set -u; base=$1; ref=$2; CL=buildpack-deps:trixie; cd "$(mktemp -d)"; chmod a+rx .; mkdir tls; cd tls
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=test-ca -keyout ca.key -out ca.crt 2> /dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout redis.key -out redis.csr 2> /dev/null
openssl x509 -req -in redis.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3 -extfile <(echo subjectAltName=DNS:localhost) -out redis.crt 2> /dev/null; chmod a+r ./*; cd ..
if [ "$base" = image ]; then IMG=redis:$ref; BIN=redis-server; MORE=(); docker pull -q "$IMG" > /dev/null; echo "image $IMG $(docker image inspect -f '{{index .RepoDigests 0}}' "$IMG")"
else IMG=buildpack-deps:$base; BIN=/src/src/redis-server; git clone -q --depth 1 -b "$ref" https://github.com/redis/redis src; echo "redis $ref $(git -C src rev-parse HEAD), built on $IMG"
  docker run --rm -v "$PWD/src:/src" -w /src "$IMG" make -s -j4 BUILD_TLS=yes MALLOC=libc > build.log 2>&1 || { tail -n 20 build.log; exit 1; }; MORE=(-v "$PWD/src:/src:ro"); fi
echo "server: $(docker run --rm "${MORE[@]}" --entrypoint $BIN "$IMG" --version | cut -c1-60); $(docker run --rm --entrypoint sh "$IMG" -c "dpkg -l | grep -o 'libssl3[a-z0-9]*:[a-z0-9]* *[^ ]*'" | tr -s ' ')"
echo "client: $(docker run --rm $CL openssl version)"
ask() { docker run --rm --network container:srv -v "$PWD/tls:/tls:ro" -w /tls $CL sh -c "openssl s_client -connect localhost:6379 -tls1_3 $1 -cert redis.crt -key redis.key -CAfile ca.crt < /dev/null 2>&1"; }
for list in "" X25519:prime256v1 X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1; do
  echo; echo "=== tls-groups: ${list:-not set}"; L=(); [ -n "$list" ] && L=(--tls-groups "$list")
  docker run -d --name srv --network none "${MORE[@]}" -v "$PWD/tls:/tls:ro" --entrypoint $BIN "$IMG" --port 0 --tls-port 6379 --tls-cert-file /tls/redis.crt --tls-key-file /tls/redis.key --tls-ca-cert-file /tls/ca.crt --save '' "${L[@]}" > /dev/null || exit 1; sleep 3
  if [ "$(docker inspect -f '{{.State.Running}}' srv)" = true ]; then
    echo "starts: yes"; ask "-groups X25519MLKEM768" > a; echo "the page's command prints: $(grep -E 'Negotiated TLS1.3 group|Peer Temp Key' a | paste -sd'|')"; echo "what its grep hides: $(grep -o 'alert [a-z ]*failure' a | head -n 1)"
    ask "" > b; echo "the same without -groups: $(grep -E 'Negotiated TLS1.3 group|Peer Temp Key' b | paste -sd'|')"
  else echo "starts: NO"; docker logs srv 2>&1 | grep -i 'tls\|ssl' | tail -n 3; fi
  docker rm -f srv > /dev/null; done
