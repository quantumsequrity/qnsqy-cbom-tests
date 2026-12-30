#!/usr/bin/env bash
# Starts the SSH servers of all cases in the docker network "nx". The password and the keys are made for this run and never printed.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p ../t
openssl rand -hex 12 > ../t/password
openssl rand -hex 12 > ../t/phrase
ssh-keygen -q -t ed25519 -N '' -C test -f ../t/key
ssh-keygen -q -t rsa -b 3072 -m PEM -N "$(cat ../t/phrase)" -C test -f ../t/rsa   # the old PEM form
grep -oE '^(Proc-Type: 4,ENCRYPTED|DEK-Info: [A-Z0-9-]+)' ../t/rsa
docker network create nx > /dev/null
docker build -q --build-arg ALPINE=3.25 -t sshd:10.6 -f openssh.Dockerfile .
docker build -q --build-arg ALPINE=3.19 -t sshd:9.6 -f openssh.Dockerfile .
docker build -q -t sshd:async -f asyncssh.Dockerfile .

server() {
  local name=$1 image=$2; shift 2
  docker run -d --network nx --name "$name" --hostname "$name" "$image" -o AllowTcpForwarding=yes "$@" > /dev/null
  sed 's/^/tester:/' ../t/password | docker exec -i "$name" chpasswd > /dev/null 2>&1
  docker exec -i "$name" sh -c 'umask 077; mkdir -p /home/tester/.ssh; cat > /home/tester/.ssh/authorized_keys; chown -R tester /home/tester/.ssh' < <(cat ../t/key.pub ../t/rsa.pub)
}
server only-mlkem768x25519   sshd:10.6 -o KexAlgorithms=mlkem768x25519-sha256
docker exec only-mlkem768x25519 sh -c 'seq 1 2000000 > /home/tester/numbers.txt'
server only-mlkem768nistp256 sshd:10.6 -o KexAlgorithms=mlkem768nistp256-sha256
server defaults-10-6         sshd:10.6
server defaults-9-6          sshd:9.6
server only-sha1             sshd:9.6 -o KexAlgorithms=diffie-hellman-group14-sha1 -o HostKeyAlgorithms=ssh-rsa -o MACs=hmac-sha1 -o Ciphers=aes128-cbc
server only-3des             sshd:9.6 -o Ciphers=3des-cbc
server only-md5              sshd:9.6 -o Ciphers=aes128-ctr -o MACs=hmac-md5
server only-sntrup761        sshd:10.6 -o KexAlgorithms=sntrup761x25519-sha512
server mldsa-host-key        sshd:10.6 -o HostKey=/etc/ssh/ssh_host_mldsa44_ed25519_key
docker run -d --network nx --name only-mlkem1024nistp384 -v "$PWD/../t/password:/password:ro" sshd:async mlkem1024nistp384-sha384 22 /password > /dev/null
sleep 3
docker ps --format '{{.Names}} {{.Status}}'
docker exec defaults-10-6 ssh -V; docker exec defaults-9-6 ssh -V
