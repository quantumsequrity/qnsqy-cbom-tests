#!/bin/bash
# Does a node start with definitions.import_backend = https and no definitions.tls settings?
set -u; I=$1; cd "$(mktemp -d)"; docker pull -q "$I" > /dev/null; docker image inspect "$I" --format '{{index .RepoDigests 0}}'
docker run --rm "$I" sh -c 'rabbitmqctl version; . /etc/os-release; echo "$PRETTY_NAME"; erl -noshell -eval "io:format(\"OTP ~s~n\",[erlang:system_info(otp_release)]),halt()."; ls -l /etc/ssl/certs/ca-certificates.crt | cut -c1-60'
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=Test CA" 2> /dev/null
openssl req -newkey rsa:2048 -nodes -keyout s.key -out s.csr -subj "/CN=defs.test" 2> /dev/null
openssl x509 -req -in s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile <(echo "subjectAltName=DNS:defs.test") -out s.pem 2> /dev/null
echo '{"vhosts":[{"name":"/"}],"queues":[{"name":"from-https","vhost":"/","durable":true,"auto_delete":false,"arguments":{}}]}' > d.json
docker network create t > /dev/null
docker run -d --name web --network t --network-alias defs.test -v "$PWD:/w:ro" -w /w python:3.13-slim python -c 'import http.server,ssl
s=http.server.ThreadingHTTPServer(("",443),http.server.SimpleHTTPRequestHandler); c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("s.pem","s.key"); s.socket=c.wrap_socket(s.socket,server_side=True); s.serve_forever()' > /dev/null
PUBLIC=https://raw.githubusercontent.com/rabbitmq/sample-configs/main/queues/5k-classic-queues.json
node() { # NAME SETTINGS  more docker options
  echo; echo "=== $1"; printf "$2" > n.conf; sed 's/^/    /' n.conf; docker rm -f node > /dev/null 2>&1
  docker run -d --name node --network t -v "$PWD/n.conf:/etc/rabbitmq/conf.d/90-definitions.conf:ro" -v "$PWD/ca.pem:/own-ca.pem:ro" "${@:3}" "$I" > /dev/null
  for i in $(seq 1 60); do docker logs node 2>&1 | grep -q 'BOOT FAILED' && break; docker logs node 2>&1 | grep -qi 'startup complete' && break; [ "$(docker inspect -f '{{.State.Running}}' node)" = true ] || break; sleep 1; done; sleep 3
  if docker logs node 2>&1 | grep -q 'BOOT FAILED'; then echo "RESULT: BOOT FAILED"; docker logs node 2>&1 | grep -A 14 'BOOT FAILED' | head -16
  elif docker logs node 2>&1 | grep -qi 'startup complete'; then echo "RESULT: started"; docker exec node rabbitmqctl -q list_queues name 2> /dev/null | head -4; else echo "RESULT: something else"; docker logs node 2>&1 | tail -8; fi; }
node "the two lines, a public server" "definitions.import_backend = https\ndefinitions.https.url = $PUBLIC\n"
node "the same, with the system's CA file named" "definitions.import_backend = https\ndefinitions.https.url = $PUBLIC\ndefinitions.tls.cacertfile = /etc/ssl/certs/ca-certificates.crt\n"
node "own server, certificate for the exact name, CA file named" "definitions.import_backend = https\ndefinitions.https.url = https://defs.test/d.json\ndefinitions.tls.cacertfile = /own-ca.pem\n"
node "own server, its CA is in the system's list, no definitions.tls settings" "definitions.import_backend = https\ndefinitions.https.url = https://defs.test/d.json\n" -v "$PWD/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro"
node "no definitions at all (control)" "\n"
