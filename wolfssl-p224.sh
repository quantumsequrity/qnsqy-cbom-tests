#!/bin/bash
# wolfssl-p224.sh: wolfSSL's server names P-224 in its HelloRetryRequest. Can a client use P-224 then?
# OpenSSL's client never offers P-224 in TLS 1.3, so GnuTLS's client asks: first with a key share for P-192, which wolfSSL does not take, so that the retry comes.
set -u
(cd wolfssl && exec examples/server/server -p 24100 -i -x -d -v d -c "$OLDPWD/certs/rsa.crt" -k "$OLDPWD/certs/rsa.key") > wolfssl-p224.txt 2>&1 &
trap 'kill %1' EXIT
sleep 2
ask() {
  echo | timeout 10 gnutls-cli -d 5 --single-key-share --insecure --no-ca-verification -p 24100 127.0.0.1 \
    --priority "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-SECP192R1:+GROUP-$1" > "ask-$1.txt" 2>&1
  echo "$1: retry $(grep -c "HRR key share with $1" "ask-$1.txt"), $(grep -m1 -E '^- Description|^\*\*\* Fatal' "ask-$1.txt")"
}
ask SECP224R1
ask SECP256R1        # the control: the same way with P-256 has to work
grep -a -m1 'SSL_accept error' wolfssl-p224.txt
grep -q 'HRR key share with SECP224R1' ask-SECP224R1.txt && ! grep -q '^- Description' ask-SECP224R1.txt &&
  grep -q 'HRR key share with SECP256R1' ask-SECP256R1.txt && grep -q '^- Description: (TLS1.3' ask-SECP256R1.txt &&
  echo "planned 2, measured 2: P-224 is named and then refused, P-256 works"
