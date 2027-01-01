#!/bin/bash
# Does a pull with pull request 20978 finish behind a box that drops every first TLS message above 1460 bytes?
# Ollama follows a registry's forwarding only to a public address, so two such addresses are put on this machine's own loopback. Nothing leaves it.
sudo ip addr add 52.0.9.1/32 dev lo; sudo ip addr add 52.0.9.2/32 dev lo; printf '52.0.9.1 registry.test\n52.0.9.2 data.test\n' | sudo tee -a /etc/hosts > /dev/null
set -u; T=$PWD; R=$(git ls-remote https://github.com/ollama/ollama refs/pull/20978/head | cut -f1); M=$(git ls-remote https://github.com/ollama/ollama refs/heads/main | cut -f1)
echo "pull request 20978: $R | main: $M"; cd "$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=registry.test -addext "subjectAltName=DNS:registry.test,DNS:data.test" 2> /dev/null
build() { git init -q "$1"; (cd "$1" && git fetch -q --depth 1 https://github.com/ollama/ollama "$2" && git checkout -q FETCH_HEAD && go build -o "../bin-$1" . ) > "build-$1.log" 2>&1 && echo "built $1 with $(go version | cut -d' ' -f3)" || { echo "BUILD FAILED $1"; tail -5 "build-$1.log"; }; }
build pr "$R" & build main "$M" & wait
python3 "$T/ollama_net.py" >> net.log 2>&1 & sleep 1
try() { # NAME BINARY PORT SECONDS  environment
  echo; echo "=== $1"; : > net.log; d=$(mktemp -d); env SSL_CERT_FILE=$PWD/c.pem OLLAMA_HOST=127.0.0.1:11500 OLLAMA_MODELS=$d HOME=$d "${@:5}" ./bin-$2 serve > "serve.log" 2>&1 & s=$!; sleep 3
  t=$SECONDS; env OLLAMA_HOST=127.0.0.1:11500 HOME=$d timeout "$4" ./bin-$2 pull "registry.test:$3/library/tiny:latest" > pull.log 2>&1; r=$?
  echo "RESULT: $([ $r = 124 ] && echo "not finished after $4 s" || echo "ended with $r after $((SECONDS - t)) s")"; tr '\r' '\n' < pull.log | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -av '^ *$' | sort | uniq -c | sort -rn | head -4; echo "the network saw:"; head -14 net.log; kill $s; wait $s 2> /dev/null; }
try "pull request, no box in between (control)" pr 5000 60
try "pull request, with the box" pr 5443 240
grep -a "classical" serve.log | head -4
try "pull request, with the box, GODEBUG=tlsmlkem=0 (control)" pr 5443 60 GODEBUG=tlsmlkem=0
try "pull request, with a box for everything above 1400 bytes, GODEBUG=tlskex=pq: no retry without the hybrids wanted" pr 5444 120 GODEBUG=tlskex=pq
grep -a "classical\|no supported" serve.log | head -4
try "main, with the box" main 5443 120
