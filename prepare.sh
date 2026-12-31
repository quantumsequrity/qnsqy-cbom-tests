#!/bin/bash
# prepare.sh: certificates and DH groups for this run only, and our own signed copy of the two templates.
# nuclei 3.11.1 does not run a JavaScript template without a signature, so the copy is signed with a key that is made here ("nuclei -sign").
# That adds one line, "# digest", at the end and changes nothing else.
set -euo pipefail
name=tls.example.test
mkdir -p certs sign
: > empty.cnf
cert() {     # NAME, kind of key: a self-signed certificate
  local n=$1; shift
  MSYS_NO_PATHCONV=1 openssl req -x509 -nodes "$@" -keyout certs/$n.key -out certs/$n.crt -days 30 -subj "/O=$n/CN=$name" -addext "subjectAltName=DNS:$name" 2> /dev/null
  cat certs/$n.crt certs/$n.key > certs/$n.pem
  openssl pkcs12 -export -name $n -in certs/$n.crt -inkey certs/$n.key -passout pass:changeit -out certs/$n.p12
}
cert rsa -newkey rsa:2048
cert p256 -newkey ec -pkeyopt ec_paramgen_curve:P-256
cert p384 -newkey ec -pkeyopt ec_paramgen_curve:P-384
cert ed25519 -newkey ed25519
cert client -newkey ec -pkeyopt ec_paramgen_curve:P-256
openssl genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 -pkeyopt dsa_paramgen_q_bits:256 -out certs/dsaparam.pem 2> /dev/null
cert dsa -newkey dsa:certs/dsaparam.pem

openssl genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 -out certs/ffdhe2048.pem
openssl dhparam -out certs/dh1024.pem 1024 2> /dev/null
# RFC 5114, section 2.3 (IKE group 24), as OpenSSL knows it, and parameters of the FIPS 186 type (p comes from DSA parameters, so (p-1)/2 is not a prime).
# p and g of both are written as plain "DH PARAMETERS", because GnuTLS does not read the X9.42 form.
openssl genpkey -genparam -algorithm DHX -pkeyopt dh_rfc5114:3 -out certs/x942-group24.pem
openssl dhparam -dsaparam -out certs/x942-fips186.pem 2048 2> /dev/null
for n in group24 fips186; do
  openssl asn1parse -in certs/x942-$n.pem | awk -F: '/INTEGER/ {print $NF}' > certs/$n.txt
  printf 'asn1=SEQUENCE:dh\n[dh]\np=INTEGER:0x%s\ng=INTEGER:0x%s\n' "$(sed -n 1p certs/$n.txt)" "$(sed -n 2p certs/$n.txt)" > certs/$n.cnf
  openssl asn1parse -genconf certs/$n.cnf -noout -out certs/$n.der
  openssl dhparam -inform DER -in certs/$n.der -out certs/$n.pem
done
chmod 644 certs/*        # they live as long as this run, and the servers in containers run under other accounts

openssl ecparam -name prime256v1 -genkey -noout -out sign/ec.key
MSYS_NO_PATHCONV=1 openssl req -x509 -key sign/ec.key -subj /CN=trial -days 3 -out sign/ec.crt
sed 's/EC PRIVATE KEY/PD NUCLEI USER PRIVATE KEY/' sign/ec.key > sign/key.pem
sed 's/CERTIFICATE/PD NUCLEI USER CERTIFICATE/' sign/ec.crt > sign/cert.pem
mkdir signed changed
cp templates/*.yaml signed/ && cp templates/*.yaml changed/
patch -s -p1 -d changed < changed.patch          # the changes that README.md explains, tried on the same servers
for d in signed changed; do
  NUCLEI_USER_CERTIFICATE=sign/cert.pem NUCLEI_USER_PRIVATE_KEY=sign/key.pem "${NUCLEI:-nuclei}" -sign -t "$PWD/$d" -duc < /dev/null 2>&1 | grep -i signatures
done
for f in templates/*.yaml; do [ "$(diff "$f" "signed/${f##*/}" | grep -c '^[<>]')" = 1 ] && tail -n 1 "signed/${f##*/}" | grep -q '^# digest: ' && echo "signed copy: ${f##*/}, one line more"; done
