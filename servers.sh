#!/usr/bin/env bash
# Starts the SSH servers of the trial. The password and the key of the user are
# made for this run and never printed.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p t
[ -s t/password ] || openssl rand -hex 12 > t/password
[ -s t/key ] || ssh-keygen -q -t ed25519 -N '' -C trial -f t/key

for alpine in 3.25 3.12; do
  docker build -q --build-arg ALPINE=$alpine -t sshd:$alpine - > /dev/null <<'DOCKERFILE'
ARG ALPINE
FROM alpine:${ALPINE}
RUN apk add --no-cache openssh && ssh-keygen -A && adduser -D tester
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
DOCKERFILE
done

docker rm -f only-hybrid defaults new-keys old > /dev/null 2>&1 || true
server() {
  local name=$1 image=$2 port=$3; shift 3
  docker run -d --name "$name" -p "127.0.0.1:$port:22" "$image" "$@" > /dev/null
  sed 's/^/tester:/' t/password | docker exec -i "$name" chpasswd > /dev/null 2>&1
  docker exec -i "$name" sh -c 'umask 077; mkdir -p /home/tester/.ssh; cat > /home/tester/.ssh/authorized_keys' < t/key.pub
  docker exec -i "$name" sh -c 'umask 077; cat > /home/tester/key; seq 1 450000 > /home/tester/numbers.txt; chown -R tester /home/tester' < t/key
}
server only-hybrid sshd:3.25 2301 -o LogLevel=DEBUG1 -o KexAlgorithms=mlkem768x25519-sha256
server defaults    sshd:3.25 2302 -o LogLevel=DEBUG2
server new-keys    sshd:3.25 2303 -o LogLevel=DEBUG1 -o KexAlgorithms=mlkem768x25519-sha256 -o RekeyLimit=1M
server old         sshd:3.12 2304 -o LogLevel=DEBUG2
sleep 2
docker exec defaults ssh -V
docker exec old ssh -V
