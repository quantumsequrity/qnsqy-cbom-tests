#!/bin/bash
# Teleport: which key exchange does its SSH server use without a list, with the list of the documentation page, and with one line more? Runs in debian:13 (OpenSSH 10).
set -u; apt-get update -qq > /dev/null; apt-get install -y -qq curl openssh-client ca-certificates git > /dev/null 2>&1
V=$(for v in 19.{0..9}.{0..9}; do curl -fsSI -m 20 "https://cdn.teleport.dev/teleport-v$v-linux-amd64-bin.tar.gz" > /dev/null 2>&1 && echo "$v"; done | sort -V | tail -n 1); M=$(git ls-remote https://github.com/gravitational/teleport refs/heads/master | cut -f1)
curl -fsSL "https://cdn.teleport.dev/teleport-v$V-linux-amd64-bin.tar.gz" | tar xz; curl -fsSL "https://raw.githubusercontent.com/gravitational/teleport/$M/docs/pages/includes/config-reference/auth-service.yaml" > page.yaml
echo "Teleport $V ($(teleport/teleport version)) | page at master $M | $(ssh -V 2>&1)"
sed -n '/^  kex_algos:/,/^ *$/p' page.yaml | grep -E 'kex_algos|^ *- ' > list.txt; echo "the page's list:"; cat list.txt; [ "$(grep -c -- - list.txt)" -ge 5 ] || { echo "LIST NOT FOUND"; exit 1; }
try() { # NAME  lines for the section "teleport"
  rm -rf /var/lib/t; { printf 'version: v3\nteleport:\n  nodename: n\n  data_dir: /var/lib/t\n  log: {severity: ERROR}\n'; printf '%s' "$2"; printf '\nauth_service: {enabled: yes, cluster_name: example.test, listen_addr: 127.0.0.1:3025}\nssh_service: {enabled: yes, listen_addr: 127.0.0.1:3022}\nproxy_service: {enabled: no}\n'; } > t.yaml
  teleport/teleport start -c t.yaml > t.log 2>&1 & p=$!
  for i in $(seq 60); do (echo > /dev/tcp/127.0.0.1/3022) 2> /dev/null && break; sleep 1; done
  out=$(timeout 20 ssh -vv -p 3022 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null nobody@127.0.0.1 true 2>&1 | tr -d '\r')
  echo; echo "=== $1"; echo "used: $(echo "$out" | sed -n 's/^debug1: kex: algorithm: //p')"; echo "the server offers: $(echo "$out" | sed -n '/peer server KEXINIT proposal/,$p' | sed -n 's/^debug2: KEX algorithms: //p' | head -1)"; grep -iE 'error|unsupported|unknown' t.log | head -3; kill $p; wait $p 2> /dev/null; }
try "no list" ""
try "the page's list" "$(cat list.txt)"
try "the page's list and one line more" "$(sed 's/^  kex_algos:.*/&\n    - mlkem768x25519-sha256/' list.txt)"
