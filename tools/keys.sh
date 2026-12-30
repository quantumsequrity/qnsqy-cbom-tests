#!/usr/bin/env bash
# keys.sh FOLDER: two authorities and three certificates for this trial, valid for ten days
set -euo pipefail
mkdir -p "$1"
cd "$1"

authority() { # FILE NAME
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 10 -subj "/O=TLS probe/CN=$2" -keyout "$1.key" -out "$1.pem" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
}
certificate() { # FILE AUTHORITY NAMES
  openssl req -newkey rsa:2048 -nodes -sha256 -subj "/O=TLS probe/CN=$1" -keyout "$1.key" -out "$1.csr"
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$2.pem" -CAkey "$2.key" -set_serial "0x$(openssl rand -hex 8)" -sha256 -days 9 -extfile "$1.ext" -out "$1.pem"
}

{
  authority user-ca "TLS probe, added by the user"
  authority file-ca "TLS probe, named in the app"
  names=IP:10.0.2.2,IP:127.0.0.1,DNS:localhost
  certificate server user-ca "$names"
  certificate server-of-file-ca file-ca "$names"
  certificate other-name user-ca DNS:other.example
} 2> openssl.log || { cat openssl.log; exit 1; }
