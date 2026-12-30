#!/bin/sh
# A test CA and one RSA certificate for each name. Nothing of it is printed or kept.
# certs.sh FOLDER NAME...
set -eu
umask 077
dir=$1; shift; mkdir -p "$dir"; cd "$dir"
openssl req -x509 -newkey rsa:3072 -nodes -days 7 -subj "/CN=Test CA" -keyout ca.key -out ca.pem 2>/dev/null
for n in "$@"; do
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout "$n.key" -out "$n.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\nbasicConstraints=CA:FALSE\n' "$n" > "$n.ext"
  openssl x509 -req -in "$n.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 7 -extfile "$n.ext" -out "$n.pem" 2>/dev/null
  rm "$n.csr" "$n.ext"
done
openssl dhparam -dsaparam -out dh.pem 2048 2>/dev/null
rm ca.key
chmod 755 . ; chmod 644 ./*.pem ./*.key
