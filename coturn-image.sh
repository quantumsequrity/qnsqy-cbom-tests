#!/bin/bash
# Runs on a GitHub machine with Docker: coturn-image.sh debian | alpine. What coturn's AGENTS.md asks for besides the builds and the scripts:
# the container image built from today's main with our change (coturn.patch), the project's own tests of that image, and the style check with clang-format 15.
# Then one question of our own: which key exchange does a server in that image give when it gets the list from the documentation?
set -u; d=$1; cd "$(mktemp -d)"; git clone -q https://github.com/coturn/coturn c; cd c; echo "coturn main $(git rev-parse HEAD)"
git apply --whitespace=error-all "$GITHUB_WORKSPACE/coturn.patch" && echo "the change fits" || { echo "THE CHANGE DOES NOT FIT"; exit 1; }
bad=0
if [ "$d" = debian ]; then sudo apt-get install -qq -y clang-format-15 > /tmp/apt.log 2>&1; clang-format-15 --version
  f=$(find . \( -iname '*.c' -o -iname '*.h' \) -not -name ns_turn_khash.h | xargs clang-format-15 --dry-run -Werror 2>&1 | grep -c 'error:'); echo "style check, as in make lint: $f faults"; [ "$f" = 0 ] || bad=1; fi
cd docker/coturn; make docker.image dockerfile="$d" tag=try platform=linux/amd64 > /tmp/image.log 2>&1 || { echo "THE IMAGE DOES NOT BUILD"; tail -n 20 /tmp/image.log; exit 1; }
i=$(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep ':try$' | head -n 1); echo "image $i built; its help names the list: $(docker run --rm --entrypoint turnserver "$i" --help 2>&1 | grep -c 'X25519MLKEM768')"
make test.docker tag=try platform=linux/amd64 > /tmp/bats.log 2>&1; r=$?; echo "the project's tests of the image: exit $r, $(grep -cE '^ok ' /tmp/bats.log) ok, $(grep -cE '^not ok ' /tmp/bats.log) not ok"; [ $r = 0 ] || { bad=1; grep -A12 '^not ok' /tmp/bats.log | head -n 60; }
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 2 -subj /CN=localhost 2> /dev/null; chmod 644 /tmp/k.pem
for g in "" X25519MLKEM768:X25519:P-256 P-384; do docker run -d --name srv --network host -v /tmp/k.pem:/k.pem:ro -v /tmp/c.pem:/c.pem:ro "$i" -n --cert /c.pem --pkey /k.pem --no-auth --log-file stdout ${g:+--ec-curve-name "$g"} > /dev/null
  for n in $(seq 40); do (echo > /dev/tcp/127.0.0.1/5349) 2> /dev/null && break; sleep .2; done
  a=$(docker run --rm --network host alpine:3.23 sh -c 'apk add -q openssl; openssl version >&2; openssl s_client -connect 127.0.0.1:5349 -tls1_3 < /dev/null 2> /dev/null' 2> /tmp/v | sed -n 's/^Negotiated TLS1.3 group: *//p;s/^\(Server\|Peer\) Temp Key: *//p' | head -n 1)
  echo "--ec-curve-name ${g:-(not set)}: ${a:-no connection} | client: $(cat /tmp/v)"; docker rm -f srv > /dev/null; done
echo "RESULT: $d: $([ $bad = 0 ] && echo good || echo NOT GOOD)"; exit $bad
