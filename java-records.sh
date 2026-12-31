#!/bin/bash
# java-records.sh: what does Java 21 send in TLS 1.3 when its certificate does not fit what the client takes?
# One line for each record that the server sends: its type, its length, and what is in it. OpenSSL can read it, because it is the client.
set -u
for cert in p256 p384 ed25519; do
  for takes in ecdsa_secp256r1_sha256 ed448; do
    "$JAVA_HOME_21_X64/bin/java" servers/Server.java 24500 false TLSv1.3 certs/$cert.p12 > java-records.txt 2>&1 &
    for _ in $(seq 60); do sleep 0.25; (exec 3<> /dev/tcp/127.0.0.1/24500) 2> /dev/null && break; done
    echo "certificate $cert, client takes only $takes"
    OPENSSL_CONF=$PWD/empty.cnf timeout 10 openssl s_client -connect 127.0.0.1:24500 -tls1_3 -servername tls.example.test -sigalgs $takes -groups X25519 -msg < /dev/null 2>&1 | python3 -c '
import re, sys
for m in re.finditer(r"^<<< [^,\n]*, ([^\n]*)\n((?:    [0-9a-f ]+\n)+)", sys.stdin.read(), re.M):
    name, b = m.group(1), bytes.fromhex(re.sub(r"\s", "", m.group(2)))
    if name.startswith("RecordHeader"):
        print("  record %02x, %d bytes" % (b[0], b[3] * 256 + b[4]))
    elif not name.startswith("Inner"):
        print("      " + name)'
    kill $!; wait $! 2> /dev/null
  done
done
exit 0
