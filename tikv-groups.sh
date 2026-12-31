#!/bin/bash
# Which key exchange groups do the TLS ports of TiKV (20160) and PD (2379) accept, and what does TiKV offer as a client?
# Every expected line is compared, the exit code is 1 when one differs or one is missing.
#   ENGINE  docker or podman
#   PD      an image with /pd-server          TIKV  an image with /tikv-server
#   CLIENT  an image with OpenSSL 3.5 or newer and bash          GO  an image with the Go version to try
#   EXTRA   more arguments for "run", may be empty          NOFILE  limit of open files (TiKV wants a high one)
# One container has the network, a loopback alone. All others join it. Keys are made new and never printed.
set -u
: "${ENGINE:=docker}" "${PD:?}" "${TIKV:?}" "${CLIENT:?}" "${GO:?}" "${EXTRA:=}" "${NOFILE:=1000000}"
PLANNED=15; done=0; bad=0; ROWS=''
D=$(mktemp -d); chmod 755 "$D"; mkdir "$D/certs" "$D/conf" "$D/go"
# The one with the network goes last, the others depend on it.
clean() { $ENGINE rm -f tikv-groups-peer tikv-groups-two tikv-groups-tikv >/dev/null 2>&1; $ENGINE rm -f tikv-groups >/dev/null 2>&1; }
trap 'clean; rm -rf "$D" 2>/dev/null' EXIT
clean

want() { done=$((done+1)); if [ "$2" = "$3" ]; then echo "CASE ok   $1: $3"; else bad=$((bad+1)); echo "CASE BAD  $1: expected '$2', got '$3'"; fi; }
title() { echo; echo "######## $*"; }
join() { local name=$1; shift; $ENGINE run "$name" --network container:tikv-groups $EXTRA -v "$D/certs:/certs:ro,z" -v "$D/conf:/conf:ro,z" -v "$D/go:/client:ro,z" "$@"; }

# One authority and one RSA certificate for everybody, so that only the key exchange differs.
$ENGINE run --rm --network none $EXTRA -v "$D/certs:/certs:z" "$CLIENT" bash -c '
  set -e; cd /certs
  openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=trial-ca -days 2 -keyout /tmp/ca.key -out ca.pem 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=node -keyout node.key -out /tmp/node.csr 2>/dev/null
  printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n" > /tmp/ext
  openssl x509 -req -in /tmp/node.csr -CA ca.pem -CAkey /tmp/ca.key -CAcreateserial -CAserial /tmp/serial -days 2 -extfile /tmp/ext -out node.pem 2>/dev/null
  chmod 644 ca.pem node.pem node.key' || { echo "no certificates"; exit 1; }

cat > "$D/conf/tikv.toml" <<'T'
[security]
ca-path = "/certs/ca.pem"
cert-path = "/certs/node.pem"
key-path = "/certs/node.key"
[storage]
reserve-space = "0MB"
reserve-raft-space = "0MB"
[storage.block-cache]
capacity = "256MB"
T
cat > "$D/go/go.mod" <<'T'
module client

go 1.26
T
cat > "$D/go/main.go" <<'T'
// A client with the defaults of Go: only the authority, the own certificate and the protocol h2 are set.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

func main() {
	ca, err := os.ReadFile("/certs/ca.pem")
	if err != nil {
		fmt.Println("no authority:", err)
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	pair, err := tls.LoadX509KeyPair("/certs/node.pem", "/certs/node.key")
	if err != nil {
		fmt.Println("no certificate:", err)
		return
	}
	conn, err := tls.Dial("tcp", os.Args[1], &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}})
	if err != nil {
		fmt.Println("refused:", err)
		return
	}
	defer conn.Close()
	state := conn.ConnectionState()
	retry := "at once"
	if state.HelloRetryRequest {
		retry = "after one more round trip"
	}
	fmt.Printf("%v %s\n", state.CurveID, retry)
}
T
$ENGINE run --rm --network none $EXTRA -v "$D/go:/src:z" "$GO" sh -c 'go version; cd /src && CGO_ENABLED=0 go build -trimpath -o client . && chmod 755 client' || { echo "the Go client was not built"; exit 1; }

ask() { # port, then arguments for s_client: the group of the connection, or "refused"
  local port=$1 o; shift
  o=$(join --rm "$CLIENT" bash -c 'timeout 15 openssl s_client -connect "127.0.0.1:$0" -tls1_3 -alpn h2 -CAfile /certs/ca.pem -cert /certs/node.pem -key /certs/node.key "$@" </dev/null 2>&1' "$port" "$@")
  if echo "$o" | grep -q '^New, TLSv1.3'; then echo "$o" | sed -n 's/^Negotiated TLS1.3 group: //p;s/^Peer Temp Key: ECDH, \([^,]*\),.*/\1/p;s/^Peer Temp Key: \([^,]*\), [0-9]* bits$/\1/p' | head -1
  elif echo "$o" | grep -q '^New, (NONE)'; then echo refused   # connected, but no handshake: an alert or a closed connection
  else echo "something else: $(echo "$o" | grep -v '^$' | tail -2 | tr '\n' ' ')"; fi; }
ready() { # port: waits up to two minutes for a TLS answer to a client that offers P-256
  for _ in $(seq 60); do [ "$(ask "$1" -groups P-256)" = prime256v1 ] && return 0; sleep 2; done; return 1; }
gone() { echo "$1 does not answer, its last lines:"; $ENGINE logs "$2" 2>&1 | tail -15 | cut -c1-400; exit 1; }

title "versions"
$ENGINE run --rm --network none $EXTRA "$CLIENT" openssl version
$ENGINE run --rm --network none $EXTRA "$PD" --version 2>&1 | head -4
$ENGINE run --rm --network none $EXTRA "$TIKV" --version 2>&1 | head -6
$ENGINE run --rm --network none $EXTRA --entrypoint grep "$TIKV" -a -o -m1 -E 'OpenSSL 3\.[0-9]+\.[0-9]+ [0-9]+ [A-Z][a-z]+ 20[0-9]+' /tikv-server 2>/dev/null | head -1 | sed 's/^/inside tikv-server: /'

$ENGINE run -d --name tikv-groups --network none $EXTRA --ulimit "nofile=$NOFILE:$NOFILE" -v "$D/certs:/certs:ro,z" "$PD" --name=pd --data-dir=/pd-data \
  --client-urls=https://127.0.0.1:2379 --advertise-client-urls=https://127.0.0.1:2379 --peer-urls=https://127.0.0.1:2380 --advertise-peer-urls=https://127.0.0.1:2380 \
  --initial-cluster=pd=https://127.0.0.1:2380 --cacert=/certs/ca.pem --cert=/certs/node.pem --key=/certs/node.key >/dev/null || exit 1
ready 2379 || gone PD tikv-groups
join -d --name tikv-groups-tikv --ulimit "nofile=$NOFILE:$NOFILE" "$TIKV" --addr=127.0.0.1:20160 --status-addr=127.0.0.1:20180 --pd-endpoints=127.0.0.1:2379 --data-dir=/tikv-data --config=/conf/tikv.toml >/dev/null || exit 1
ready 20160 || gone TiKV tikv-groups-tikv

title "1. one group at a time, client OpenSSL"
for g in X25519MLKEM768 X25519 P-384 P-256; do
  case $g in P-384) name=secp384r1;; P-256) name=prime256v1;; *) name=$g;; esac
  store=refused; [ $g = P-256 ] && store=$name
  a=$(ask 20160 -groups $g); b=$(ask 2379 -groups $g)
  want "20160, client offers $g" "$store" "$a"; want "2379, client offers $g" "$name" "$b"
  ROWS="$ROWS| $g | $a | $b |
"; done

title "2. clients with their defaults"
want "20160, OpenSSL" prime256v1 "$(ask 20160)"
want "2379, OpenSSL" X25519MLKEM768 "$(ask 2379)"
want "20160, Go" "CurveP256 after one more round trip" "$(join --rm "$CLIENT" /client/client 127.0.0.1:20160)"
want "2379, Go" "X25519MLKEM768 at once" "$(join --rm "$CLIENT" /client/client 127.0.0.1:2379)"
strict=$(join --rm -e GODEBUG=tlskex=no256ecc "$CLIENT" /client/client 127.0.0.1:20160); echo "   Go with GODEBUG=tlskex=no256ecc says: $strict"
want "20160, Go with GODEBUG=tlskex=no256ecc" refused "${strict%%:*}"
want "2379, Go with GODEBUG=tlskex=no256ecc" "X25519MLKEM768 at once" "$(join --rm -e GODEBUG=tlskex=no256ecc "$CLIENT" /client/client 127.0.0.1:2379)"

title "3. TiKV as a client: a second TiKV asks a server that accepts all four groups and prints what it was offered"
join -d --name tikv-groups-peer "$CLIENT" bash -c 'sleep 150 | openssl s_server -accept 127.0.0.1:2479 -tls1_3 -alpn h2 -CAfile /certs/ca.pem -cert /certs/node.pem -key /certs/node.key -Verify 1 -groups X25519MLKEM768:X25519:P-384:P-256 2>&1' >/dev/null
join -d --name tikv-groups-two --ulimit "nofile=$NOFILE:$NOFILE" "$TIKV" --addr=127.0.0.1:20161 --status-addr=127.0.0.1:20181 --pd-endpoints=127.0.0.1:2479 --data-dir=/tikv-data --config=/conf/tikv.toml >/dev/null
offered=''; for _ in $(seq 60); do offered=$($ENGINE logs tikv-groups-peer 2>&1 | sed -n 's/^Supported groups: *//p' | head -1); [ -n "$offered" ] && break; sleep 1; done
want "groups that TiKV offers to PD" secp256r1 "$(echo $offered)"

title "table"; printf '| client offers | port 20160 (TiKV) | port 2379 (PD) |\n|---|---|---|\n%s' "$ROWS"
echo; echo "SUMMARY planned=$PLANNED measured=$done bad=$bad"
[ "$bad" = 0 ] && [ "$done" = "$PLANNED" ]
