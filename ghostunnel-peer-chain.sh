#!/bin/bash
# Pull request 896 of ghostunnel writes the type of the peer's key into the log (peer-key=ECDSA-P384).
# GODEBUG=tlsauth=no256ecc refuses 256-bit curves. Does the log find every peer that the setting refuses?
#
#   bash ghostunnel-peer-chain.sh        needs git and docker; ENGINE=podman works too
#
# The pull request is built at a fixed commit. Clients with four certificate chains connect to it, once without the
# setting and once with it. All certificates are made new inside a container without a network and are never printed.
set -u
COMMIT=02022399278b6999d97478c1c1fc64ecdb0d988b   # head of the pull request, 16 December 2026
GO=docker.io/library/golang@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa   # 1.27.5-alpine
DEBIAN=docker.io/library/debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979   # 13-slim
PLANNED=33

if [ "${1:-}" != inside ]; then
  : "${ENGINE:=docker}"
  D=$(mktemp -d); trap 'rm -rf "$D"' EXIT
  git init -q "$D/src"
  git -C "$D/src" fetch -q --depth 1 https://github.com/ghostunnel/ghostunnel "$COMMIT" && git -C "$D/src" checkout -q FETCH_HEAD
  [ "$(git -C "$D/src" rev-parse HEAD)" = "$COMMIT" ] || { echo "the source is not at $COMMIT"; exit 1; }
  echo "NOTE built commit: $COMMIT"
  echo "NOTE head of pull request 896 today: $(git ls-remote https://github.com/ghostunnel/ghostunnel refs/pull/896/head | cut -f1)"
  $ENGINE run --rm --network none -v "$D/src:/src:z" -w /src -e CGO_ENABLED=0 "$GO" sh -c 'go version && go build -trimpath -buildvcs=false -o /src/ghostunnel .' || exit 1
  printf 'FROM %s\nRUN (apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssl socat) > /apt.log 2>&1 || { cat /apt.log; exit 1; }\n' "$DEBIAN" |
    $ENGINE build -q -t ghostunnel-peer-chain - > /dev/null || exit 1
  cp "$0" "$D/trial.sh"
  $ENGINE run --rm --network none -v "$D/src/ghostunnel:/ghostunnel:ro,z" -v "$D/trial.sh:/trial.sh:ro,z" ghostunnel-peer-chain bash /trial.sh inside
  exit
fi

# From here on: inside the container.
cd "$(mktemp -d)" || exit 1
n=0; ok=0
want() { n=$((n+1)); if [ "$2" = "$3" ]; then ok=$((ok+1)); echo "CASE ok   $1: $3"; else echo "CASE BAD  $1: expected '$2', got '$3'"; fi; }
title() { echo; echo "######## $*"; }

# make NAME KEY ca|leaf [ISSUER [CN]]: a new key and its certificate, signed by ISSUER or by itself, with the usual hash
declare -A kind
make() {
  local ext hash='' key="-newkey ec -pkeyopt ec_paramgen_curve:$2"; [ "$2" = ML-DSA-65 ] && key="-newkey $2"
  kind[$1]=$2; case ${kind[${4:-$1}]} in P-256) hash=-sha256;; P-384) hash=-sha384;; esac
  if [ "$3" = ca ]; then ext='-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign'
  else ext='-addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=clientAuth,serverAuth -addext subjectAltName=DNS:localhost'; fi
  openssl req -x509 $key $hash -nodes -days 2 -subj "/CN=${5:-$1}" $ext ${4:+-CA "$4.pem" -CAkey "$4.key"} -keyout "$1.key" -out "$1.pem" 2>/dev/null || { echo "no certificate for $1"; exit 1; }
}
make root384 P-384 ca;                    make root256 P-256 ca;                    make rootpq ML-DSA-65 ca;   make stranger P-384 ca
make middle256 P-256 ca root384;          make middle384 P-384 ca root256
make a P-384 leaf root384 client;         make b P-384 leaf root256 client;         make c P-384 leaf middle256 client
make d P-256 leaf root384 client;         make e P-384 leaf middle384 client;       make q ML-DSA-65 leaf rootpq client
make x P-384 leaf stranger client;        make server P-384 leaf root384;           make target P-384 leaf root256;   make serverpq ML-DSA-65 leaf rootpq
cat root384.pem root256.pem rootpq.pem > roots.pem
cat roots.pem middle384.pem > roots-and-middle.pem

title versions; openssl version; /ghostunnel --version 2>&1

socat TCP-LISTEN:8700,bind=127.0.0.1,fork,reuseaddr SYSTEM:'echo greeting from the target; cat >/dev/null' &
# tunnel NAME PORT GODEBUG mode arguments: starts ghostunnel, its log goes to NAME.log
tunnel() { local name=$1 port=$2 debug=$3 mode=$4; shift 4
  GODEBUG=$debug /ghostunnel "$mode" --listen "127.0.0.1:$port" --status "http://127.0.0.1:$((port+1000))" "$@" > "$name.log" 2>&1 &
  for _ in $(seq 100); do (exec 3<> "/dev/tcp/127.0.0.1/$((port+1000))") 2>/dev/null && return; sleep 0.1; done
  echo "ghostunnel $name does not start:"; cat "$name.log"; exit 1; }
tunnel plain   8701 ''               server --target 127.0.0.1:8700 --cert server.pem --key server.key --cacert roots.pem --allow-cn client
tunnel no256   8702 tlsauth=no256ecc server --target 127.0.0.1:8700 --cert server.pem --key server.key --cacert roots.pem --allow-cn client
tunnel middle  8706 tlsauth=no256ecc server --target 127.0.0.1:8700 --cert server.pem --key server.key --cacert roots-and-middle.pem --allow-cn client
tunnel pq      8707 tlsauth=pq       server --target 127.0.0.1:8700 --cert serverpq.pem --key serverpq.key --cacert roots.pem --allow-cn client
for k in a b c d; do cat $k.pem > $k-chain.pem; [ $k = c ] && cat middle256.pem >> c-chain.pem
  tunnel "client-$k" "$((8710 + $(printf %d "'$k") - 96))" '' client --target localhost:8702 --cert $k-chain.pem --key $k.key --cacert roots.pem; done
tunnel client-pq 8715 ''             client --target localhost:8707 --cert a.pem --key a.key --cacert roots.pem
tunnel target  8703 ''               server --target 127.0.0.1:8700 --cert target.pem --key target.key --cacert roots.pem --allow-cn client
tunnel cplain  8704 ''               client --target localhost:8703 --cert a.pem --key a.key --cacert roots.pem
tunnel cno256  8705 tlsauth=no256ecc client --target localhost:8703 --cert a.pem --key a.key --cacert roots.pem

# verdict NAME LINES CLIENT-OUTPUT: what the log says about the newest connection, and whether the client got the greeting
verdict() { local line='' got=no
  for _ in $(seq 50); do line=$(tail -n +"$(($2+1))" "$1.log" | grep -E 'opening pipe|error on' | head -n 1); [ -n "$line" ] && break; sleep 0.1; done
  grep -q 'greeting from the target' <<< "$3" && got=yes   # OpenSSL may print it in the middle of other lines
  case "$got $line" in
    yes*'opening pipe'*) echo "accepted, $(sed 's/.*\[\(tls=[^]]*\)\]$/\1/' <<< "$line")";;
    no*'error on'*)      echo "refused, $(sed 's/.*error on [^:]*127\.0\.0\.1:[0-9]*: //; s/.*error on dial: //; s/ \[offered .*//' <<< "$line")";;
    *) echo "greeting $got, log: $line";;
  esac; }
# ask NAME PORT arguments of s_client; the text of the client stays in $out
ask() { local name=$1 port=$2 before; shift 2; before=$(wc -l < "$name.log")
  out=$( sleep 1 | timeout 20 openssl s_client -connect "127.0.0.1:$port" -servername localhost -CAfile roots.pem "$@" 2>&1 | tr -d '\0')
  said=$(verdict "$name" "$before" "$out"); }
cert() { echo "-cert $1.pem -key $1.key"; }
# client: what OpenSSL itself says about the connection, to compare with the log
client() { echo "OpenSSL says $(grep -oE '^(New|Reused), TLSv1\.[23]' <<< "$out" | head -n 1), $(sed -n 's/^Negotiated TLS1.3 group: //p; s/^Peer Temp Key: \([^,]*\),.*/\1/p' <<< "$out" | head -n 1 | grep . || echo no new key exchange)"; }

p384='accepted, tls=1.3 group=X25519MLKEM768 peer-key=ECDSA-P384'
p256='accepted, tls=1.3 group=X25519MLKEM768 peer-key=ECDSA-P256'
chain='refused, tls: failed to verify certificate: tls: certificate chain is not allowed by GODEBUG setting tlsauth=no256ecc'
none="refused, tls: client didn't provide a certificate"
A='leaf P-384, CA P-384'; B='leaf P-384, CA P-256'; C='leaf P-384, intermediate P-256, root P-384'; DD='leaf P-256, CA P-384'

title "1. four clients, no setting"
ask plain 8701 $(cert a);                         want "$A" "$p384" "$said"; a1=$said
ask plain 8701 $(cert b);                         want "$B" "$p384" "$said"; b1=$said
ask plain 8701 $(cert c) -cert_chain middle256.pem; want "$C" "$p384" "$said"; c1=$said
ask plain 8701 $(cert d);                         want "$DD" "$p256" "$said"; d1=$said
title "the counter on the status port after these four"
exec 3<> /dev/tcp/127.0.0.1/9701; printf 'GET /_metrics/prometheus HTTP/1.0\r\n\r\n' >&3; counter=$(tr -d '\r' <&3 | grep '^ghostunnel_conn_tls{'); exec 3>&-
echo "$counter"
want 'counted with peer_key="ECDSA-P384"' 3 "$(sed -n 's/.*peer_key="ECDSA-P384".* //p' <<< "$counter")"
want 'counted with peer_key="ECDSA-P256"' 1 "$(sed -n 's/.*peer_key="ECDSA-P256".* //p' <<< "$counter")"

title "2. the same four, GODEBUG=tlsauth=no256ecc, TLS 1.3 (OpenSSL keeps a certificate back that the server would not accept)"
ask no256 8702 $(cert a);                         want "$A" "$p384" "$said"; a2=$said
ask no256 8702 $(cert b);                         want "$B" "$none" "$said"; b2=$said
ask no256 8702 $(cert c) -cert_chain middle256.pem; want "$C" "$none" "$said"; c2=$said
ask no256 8702 $(cert d);                         want "$DD" "$none" "$said"; d2=$said

title "   the same with TLS 1.2 (here OpenSSL sends it)"
ask no256 8702 $(cert a) -tls1_2;                 want "$A" "${p384/1.3 group=X25519MLKEM768/1.2 group=X25519}" "$said"
ask no256 8702 $(cert b) -tls1_2;                 want "$B" "$chain" "$said"
ask no256 8702 $(cert c) -cert_chain middle256.pem -tls1_2; want "$C" "$chain" "$said"
ask no256 8702 $(cert d) -tls1_2;                 want "$DD" "$chain" "$said"

# through LOG PORT: a connection through a ghostunnel client on PORT, judged by the log of the ghostunnel named LOG
through() { local before; before=$(wc -l < "$1.log"); out=$(sleep 1 | timeout 20 socat - "TCP:127.0.0.1:$2" 2>&1); said=$(verdict "$1" "$before" "$out"); }
title "3. the same four certificates in a ghostunnel client, the server has GODEBUG=tlsauth=no256ecc (this client always sends it)"
through no256 8711; want "$A" "$p384" "$said"
through no256 8712; want "$B" "$chain" "$said"
through no256 8713; want "$C" "$chain" "$said"
through no256 8714; want "$DD" "$chain" "$said"

title "4. the other direction: a ghostunnel client, the target has a leaf with P-384 below a CA with P-256"
through cplain 8704; want "client without a setting" "$p384" "$said"
through cno256 8705; want "client with GODEBUG=tlsauth=no256ecc" "$chain" "$said"

title "5. sessions, no setting"
ask plain 8701 $(cert a) -sess_out s13;           want "TLS 1.3" "OpenSSL says New, TLSv1.3, X25519MLKEM768, log says $p384" "$(client), log says $said"
ask plain 8701 $(cert a) -sess_in s13;            want "TLS 1.3 resumed" "OpenSSL says Reused, TLSv1.3, X25519MLKEM768, log says $p384" "$(client), log says $said"
ask plain 8701 $(cert a) -sess_in s13 -groups X25519; want "TLS 1.3 resumed, now with X25519 only" "OpenSSL says Reused, TLSv1.3, X25519, log says ${p384/X25519MLKEM768/X25519}" "$(client), log says $said"
tls12='accepted, tls=1.2 group=X25519 peer-key=ECDSA-P384'
ask plain 8701 $(cert a) -tls1_2 -sess_out s12;   want "TLS 1.2" "OpenSSL says New, TLSv1.2, X25519, log says $tls12" "$(client), log says $said"
ask plain 8701 $(cert a) -tls1_2 -sess_in s12;    want "TLS 1.2 resumed" "OpenSSL says Reused, TLSv1.2, no new key exchange, log says $tls12" "$(client), log says $said"

title "6. controls that have to be refused, no setting"
ask plain 8701;                                   want "no certificate" "$none" "$said"
ask plain 8701 $(cert x);                         want "$A, but a CA that the server does not know" "refused, tls: failed to verify certificate: x509: certificate signed by unknown authority" "$said"
ask plain 8701 $(cert server);                    want "a name that is not allowed" "refused, unauthorized: invalid principal, or principal not allowed" "$said"

title "7. a root with P-256 above an intermediate with P-384, GODEBUG=tlsauth=no256ecc"
ask no256 8702 $(cert e) -cert_chain middle384.pem;  want "--cacert has the root" "$chain" "$said"
ask middle 8706 $(cert e) -cert_chain middle384.pem; want "--cacert has the intermediate too" "$p384" "$said"

title "8. GODEBUG=tlsauth=pq"
ask pq 8707 $(cert a);                            want "$A" "$none" "$said"
through pq 8715;                                  want "$A, in a ghostunnel client" "${chain/no256ecc/pq}" "$said"
ask pq 8707 $(cert q);                            want "leaf ML-DSA-65, CA ML-DSA-65" "${p384/ECDSA-P384/ML-DSA-65}" "$said"

title table
row() { local log=${2##*peer-key=} with=${3%%,*}; echo "| $1 | peer-key=$log | $with |"; }
echo '| client certificate | log without the setting | with tlsauth=no256ecc |'; echo '|---|---|---|'
row "$A" "$a1" "$a2"; row "$B" "$b1" "$b2"; row "$C" "$c1" "$c2"; row "$DD" "$d1" "$d2"
echo; echo "planned $PLANNED, measured $n, as expected $ok"
[ "$n" = "$PLANNED" ] && [ "$ok" = "$PLANNED" ]
