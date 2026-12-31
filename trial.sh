#!/bin/bash
# step-ca: which key does the server show, and which clients can connect? Runs in the container of the Dockerfile, without a network.
# The authority, its keys and its password are made new here and thrown away. None of them is printed, tokens neither.
set -u
PLANNED=31; n=0; good=0
cd "$HOME" || exit 1
title() { echo; echo "== $*"; }
check() { # WHAT EXPECTED GOT
  n=$((n+1)); if [ "$2" = "$3" ]; then good=$((good+1)); echo "ok   $1: $3"; else echo "BAD  $1: expected '$2', got '$3'"; fi; }

start() { # PROGRAM FILTER: the server with the ca.json that "step ca init" made, changed by a jq filter
  jq "$2" made.json > config/ca.json
  "$1" --password-file pw config/ca.json > log 2>&1 & pid=$!
  for _ in $(seq 80); do step ca health > /dev/null 2>&1 && return; kill -0 $pid 2> /dev/null || return 1; sleep 0.25; done; return 1; }
stop() { kill $pid 2> /dev/null; wait $pid 2> /dev/null; }
reload() { kill -HUP $pid; sleep 2; step ca health > /dev/null; }

ask() { # arguments for s_client: what a client gets
  timeout 10 openssl s_client -connect localhost:9000 -servername localhost -CAfile certs/root_ca.crt -verify_return_error "$@" < /dev/null > out 2>&1
  if grep -q '^New, TLSv1' out; then
    sed -n 's/^New, \(TLSv1\.[23]\), Cipher is \(.*\)/\1 \2/p; s/^ *a:PKEY: \(.*\); sigalg.*/key \1/p; s/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: \([^,]*\),.*/\1/p' out |
      awk '/^key/ && !k {k=$0} /^TLSv1/ {t=$0} !/^key/ && !/^TLSv1/ {g=$0} END {print t ", " k ", " g}' |
      sed 's/EC, (prime256v1)/P-256/; s/EC, (secp\([0-9]*\)r1)/P-\1/; s/RSA, \([0-9]*\) (bit)/RSA \1/; s/ED25519, 256 (bit)/Ed25519/'
  else sed -n 's/.*SSL alert number \([0-9]*\).*/refused, alert \1/p' out | head -1; fi; }
said() { # a step command: "done", or the reason in the log of the server
  if "$@" > step.txt 2>&1; then echo done; else sed -n 's/.* error="\([^"]*\)".*/refused, \1/p' log | tail -1; fi; }
key() { step certificate inspect "$1" --format json | jq -r .subject_key_info.ecdsa_public_key.curve; }
provisioners() { step ca provisioner list | jq -r '[.[] | select(.type == "JWK") | .name + " " + .key.crv + " " + .key.alg] | join(", ")'; }
token() { step ca token "$2" --provisioner "$1" --password-file pw 2> /dev/null; }
alg() { step crypto jwt inspect --insecure | jq -r .header.alg; }

title "versions"; step version | head -1; step-ca version | head -1; step-ca-2890 version | head -1; openssl version

title "1. what \"step ca init\" makes"
head -c 24 /dev/urandom | base64 > pw
step ca init --name Trial --dns localhost --address 127.0.0.1:9000 --provisioner first --password-file pw --ssh > init.txt 2>&1 || { echo "step ca init failed"; exit 1; }
cp config/ca.json made.json
check "root" P-384 "$(key certs/root_ca.crt)"
check "intermediate" P-384 "$(key certs/intermediate_ca.crt)"
check "SSH host and user authority" "ecdsa-sha2-nistp384 ecdsa-sha2-nistp384" "$(cut -d' ' -f1 certs/ssh_host_ca_key.pub certs/ssh_user_ca_key.pub | xargs)"
check "first JWK provisioner" "P-256 ES256" "$(jq -r '.authority.provisioners[] | select(.type == "JWK") | .key.crv + " " + .key.alg' made.json)"
check "tls.cipherSuites in ca.json" "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" "$(jq -r '.tls.cipherSuites | join(" ")' made.json)"
check "tls.minVersion in ca.json" 1.2 "$(jq -r .tls.minVersion made.json)"

only384="-tls1_3 -sigalgs ecdsa_secp384r1_sha384"
p384='.tls.serverKey = {"kty": "EC", "crv": "P-384"}'
rsa='.tls.serverKey = {"kty": "RSA", "size": 3072}'
hybrid=X25519MLKEM768; suite13="TLSv1.3 TLS_AES_128_GCM_SHA256"; ecdsa12="TLSv1.2 ECDHE-ECDSA-AES128-GCM-SHA256"

title "2. step-ca 0.31.0 as released"
start step-ca . || echo "no start"
check "client as it comes" "$suite13, key P-256, $hybrid" "$(ask)"
check "control: client that accepts only ecdsa_secp384r1_sha384" "refused, alert 40" "$(ask $only384)"; stop
start step-ca "$p384" || echo "no start"
check "control: the same client, with serverKey P-384 in ca.json" "refused, alert 40" "$(ask $only384)"; stop

title "3. pull request 2890"
start step-ca-2890 . || echo "no start"
check "no serverKey, client as it comes" "$suite13, key P-256, $hybrid" "$(ask)"; stop
start step-ca-2890 "$p384" || echo "no start"
check "P-384, client that accepts only ecdsa_secp384r1_sha384" "$suite13, key P-384, $hybrid" "$(ask $only384)"
check "P-384, TLS 1.2" "$ecdsa12, key P-384, X25519" "$(ask -tls1_2)"; stop
start step-ca-2890 '.tls.serverKey = {"kty": "EC", "crv": "P-521"}' || echo "no start"
check "P-521, TLS 1.2" "$ecdsa12, key P-521, X25519" "$(ask -tls1_2)"; stop
start step-ca-2890 '.tls.serverKey = {"kty": "Ed25519"}' || echo "no start"
check "Ed25519, TLS 1.2" "$ecdsa12, key Ed25519, X25519" "$(ask -tls1_2)"; stop
start step-ca-2890 "$rsa" || echo "no start"
check "RSA 3072, TLS 1.3" "$suite13, key RSA 3072, $hybrid" "$(ask -tls1_3)"
check "RSA 3072, TLS 1.2" "refused, alert 40" "$(ask -tls1_2)"
check "RSA 3072, the reason in the log" "tls: no cipher suite supported by both client and server" "$(grep -o 'tls: no cipher suite supported by both client and server' log | tail -1)"; stop
start step-ca-2890 "$rsa | del(.tls.cipherSuites)" || echo "no start"
check "RSA 3072 without cipherSuites in ca.json, TLS 1.2" "refused, alert 40" "$(ask -tls1_2)"; stop
start step-ca-2890 "$rsa"' | .tls.cipherSuites += ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]' || echo "no start"
check "RSA 3072 with TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 added, TLS 1.2" "TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256, key RSA 3072, X25519" "$(ask -tls1_2)"; stop
start step-ca-2890 '.tls.serverKey = {"kty": "ML-DSA-65"}' && echo "it started"
check "ML-DSA-65 with minVersion 1.2 does not start" "an ML-DSA tls serverKey needs tls minVersion 1.3" "$(grep -o 'an ML-DSA tls serverKey needs tls minVersion 1.3' log | tail -1)"; stop

title "4. the first provisioner, replaced by one with P-384 (step-ca 0.31.0 as released)"
start step-ca . || echo "no start"
check "token of the first provisioner" ES256 "$(token first a.example | alg)"
check "certificate through the first provisioner" done "$(said step ca certificate old.example old.crt old.key --provisioner first --password-file pw)"
check "its renewal" done "$(said step ca renew --force old.crt old.key)"
step ca provisioner add short --type JWK --create --password-file pw > step.txt 2>&1; reload
check "what \"provisioner add --create\" makes" "first P-256 ES256, short P-256 ES256" "$(provisioners)"
step ca provisioner remove short > step.txt 2>&1
step crypto jwk create pub.json priv.json --kty EC --crv P-384 --password-file pw > step.txt 2>&1
step ca provisioner add second --type JWK --public-key pub.json --private-key priv.json --password-file pw > step.txt 2>&1; reload
check "with an own key" "first P-256 ES256, second P-384 ES384" "$(provisioners)"
early=$(token first b.example)
step ca provisioner remove first > step.txt 2>&1; reload
check "after \"provisioner remove\"" "second P-384 ES384, P-256 in ca.json: 0" "$(provisioners), P-256 in ca.json: $(grep -c P-256 config/ca.json)"
check "control: token of the removed provisioner" "refused, authority.Authorize: authority.authorizeSign: provisioner not found or invalid audience (https://localhost:9000/1.0/sign)" "$(said step ca certificate b.example b.crt b.key --token "$early")"
check "renewal of the certificate that came through the removed one" "refused, cahandler.Renew: authority.authorizeRenew: provisioner not found" "$(said step ca renew --force old.crt old.key)"
check "token of the new provisioner" ES384 "$(token second c.example | alg)"
check "certificate through the new provisioner" done "$(said step ca certificate new.example new.crt new.key --provisioner second --password-file pw)"
check "its renewal" done "$(said step ca renew --force new.crt new.key)"; stop

echo; echo "planned $PLANNED, measured $n, as expected $good"
[ $n = $PLANNED ] && [ $good = $PLANNED ]
