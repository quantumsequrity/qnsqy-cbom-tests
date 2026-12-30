#!/bin/sh
# Two CAs and the certificates of three members and two clients, as four sets,
# one for each step of the rotation. Needs OpenSSL 3.5 or newer.
# certs.sh FOLDER [ML-DSA-44 | ML-DSA-65 | ML-DSA-87]
#
#   1-old       ECDSA certificates, trusts the old CA
#   2-both-cas  ECDSA certificates, trusts both CAs
#   3-new       ML-DSA certificates, trusts both CAs
#   4-new-only  ML-DSA certificates, trusts the new CA
set -eu
umask 077
dir=$1; alg=${2:-ML-DSA-65}
mkdir -p "$dir"; cd "$dir"
# Go reads an ML-DSA key only when the file holds the seed alone.
key() { # old or new, file
  if [ "$1" = old ]; then openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$2" 2>/dev/null
  else openssl genpkey -algorithm "$alg" -provparam ml-dsa.output_formats=seed-only -out "$2" 2>/dev/null; fi
}
for ca in old new; do
  key $ca $ca-ca.key
  openssl req -x509 -new -key $ca-ca.key -subj "/CN=$ca CA" -days 7 -addext keyUsage=critical,keyCertSign,cRLSign -out $ca-ca.pem
done
cat old-ca.pem new-ca.pem > both-cas.pem
leaf() { # old or new, file without its ending, name
  key "$1" "$2.key"
  openssl req -new -key "$2.key" -subj "/CN=$3" -out leaf.csr
  # The server certificate is also a client certificate: the HTTP gateway of etcd uses it so.
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\n' > leaf.ext
  openssl x509 -req -in leaf.csr -CA "$1-ca.pem" -CAkey "$1-ca.key" -CAcreateserial -days 7 -extfile leaf.ext -out "$2.crt" 2>/dev/null
}
for who in m1 m2 m3 client apiserver; do
  for ca in old new; do
    mkdir -p "$who/$ca"
    leaf $ca "$who/$ca/server" "$who"
    leaf $ca "$who/$ca/peer" "$who"
  done
  for set in "1-old old old-ca.pem" "2-both-cas old both-cas.pem" "3-new new both-cas.pem" "4-new-only new new-ca.pem"; do
    set -- $set
    mkdir -p "$who/$1"
    cp "$who/$2"/* "$who/$1/"
    cp "$3" "$who/$1/ca.pem"
  done
  rm -r "$who/old" "$who/new"
done
rm -f leaf.* ./*.srl old-ca.key new-ca.key
