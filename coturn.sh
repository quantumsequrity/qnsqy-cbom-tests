#!/bin/bash
# Runs inside debian:13 (OpenSSL 3.5). Does coturn's newest code use the group that --ec-curve-name asks for?
set -eu; export DEBIAN_FRONTEND=noninteractive; apt-get update -qq > /dev/null; apt-get install -qq -y git gcc make pkg-config libevent-dev libssl-dev openssl ca-certificates > /dev/null 2>&1
cd "$(mktemp -d)"; git clone -q --depth 1 https://github.com/coturn/coturn src; cd src; echo "coturn $(git rev-parse HEAD) | $(openssl version)"
(./configure && make -j4) > ../make.log 2>&1 || { tail -5 ../make.log; exit 1; }
cd ..; openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost 2> /dev/null
for g in "" X25519MLKEM768 X25519MLKEM768:X25519:P-256 X25519:P-256 P-384 secp384r1 prime256v1 nonsense; do
  ./src/bin/turnserver -n -L 127.0.0.1 --listening-port 3478 --tls-listening-port 5349 --cert "$PWD/c.pem" --pkey "$PWD/k.pem" --no-cli --log-file stdout ${g:+--ec-curve-name "$g"} > srv.log 2>&1 & s=$!; sleep 2
  k=$(openssl s_client -connect 127.0.0.1:5349 -tls1_3 < /dev/null 2> /dev/null | sed -n 's/^Negotiated TLS1.3 group: *//p;s/^\(Server\|Peer\) Temp Key: *//p' | paste -sd' ')
  printf 'RESULT --ec-curve-name %-28s -> %-28s | log: %s\n' "${g:-(not set)}" "${k:-no connection}" "$(grep -iE 'curve|group' srv.log | head -2 | cut -c1-110 | paste -sd'/' )"; kill $s; wait $s 2> /dev/null || true; done
