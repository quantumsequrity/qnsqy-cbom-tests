#!/bin/bash
# Trial for the section "Post Quantum Cryptography" of webapps/docs/ssl-howto.xml in apache/tomcat.
# Every expected line is compared, the exit code is 1 when one differs or one is missing.
#   ENGINE   docker or podman
#   NEW      a Tomcat image with a Java that knows X25519MLKEM768 but no ML-DSA in TLS (25.0.5 or a newer 25, 27)
#   OLD      one or more Tomcat images with a Java that does not know it (the control)
#   CLIENT   an image with OpenSSL 3.5 or newer and a curl that is built with it
#   OPENSSL  the class of the OpenSSL implementation,  LISTENER  the listener that belongs to it
#   EXTRA    more arguments for "run", may be empty
# The servers have no network, a client joins the server it asks. Keys are made new and never printed.
set -u
: "${ENGINE:=docker}" "${NEW:?}" "${OLD:?}" "${CLIENT:?}" "${EXTRA:=}"
: "${OPENSSL:=org.apache.tomcat.util.net.openssl.OpenSSLImplementation}" "${LISTENER:=org.apache.catalina.core.AprLifecycleListener}"
JSSE=org.apache.tomcat.util.net.jsse.JSSEImplementation
PLANNED=27; done=0; bad=0
D=$(mktemp -d); chmod 755 "$D"; mkdir "$D/certs"; trap '$ENGINE rm -f tomcat-pqc >/dev/null 2>&1; rm -rf "$D" 2>/dev/null' EXIT

want() { done=$((done+1)); if [ "$2" = "$3" ]; then echo "CASE ok   $1: $3"; else bad=$((bad+1)); echo "CASE BAD  $1: expected '$2', got '$3'"; fi; }
title() { echo; echo "######## $*"; }

# One key store for each type of key, made with OpenSSL and with the password of the page, and the same as a PEM file.
$ENGINE run --rm --network none $EXTRA -v "$D/certs:/certs:z" "$CLIENT" bash -c '
  set -e; cd /certs
  mk() { openssl req -x509 -newkey "$2" ${3:+-pkeyopt "$3"} -nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 2 -keyout /tmp/k -out /tmp/c 2>/dev/null
         openssl pkcs12 -export -name tomcat -in /tmp/c -inkey /tmp/k -passout pass:changeit -out "localhost-$1.jks"; cat /tmp/k /tmp/c > "localhost-$1.pem"; chmod 644 localhost-*; rm /tmp/k; }
  mk rsa rsa:2048; mk ec ec ec_paramgen_curve:P-256; mk mldsa ML-DSA-65' || { echo "no certificates"; exit 1; }

cat > "$D/logging.properties" <<'P'
handlers = java.util.logging.ConsoleHandler
.handlers = java.util.logging.ConsoleHandler
java.util.logging.ConsoleHandler.level = FINE
java.util.logging.ConsoleHandler.formatter = org.apache.juli.OneLineFormatter
org.apache.tomcat.util.net.NioEndpoint.handshake.level = FINE
P

up() { # image, implementation ("" = not named), groups ("" = not set), listener ("" = none), types of the certificates
  local image=$1 impl=$2 groups=$3 listener=$4 c='' k; shift 4
  [ -z "$impl" ] || impl=" sslImplementationName=\"$impl\""
  [ -z "$groups" ] || groups=" groups=\"$groups\""
  [ -z "$listener" ] || listener="<Listener className=\"$listener\" />"
  for k in "$@"; do case $k in
    *.pem) c="$c
        <Certificate certificateFile=\"/certs/localhost-$k\" type=\"$(echo "${k%.pem}" | tr a-z A-Z)\" />" ;;
    *) c="$c
        <Certificate certificateKeystoreFile=\"/certs/localhost-$k.jks\" certificateKeystorePassword=\"changeit\" type=\"$(echo "$k" | tr a-z A-Z)\" />" ;; esac; done
  cat > "$D/server.xml" <<X
<Server port="-1">
  $listener
  <Service name="Catalina">
    <Connector port="8443" protocol="HTTP/1.1" SSLEnabled="true" scheme="https" secure="true"$impl>
      <SSLHostConfig$groups>$c
      </SSLHostConfig>
    </Connector>
    <Engine name="Catalina" defaultHost="localhost"><Host name="localhost" appBase="webapps" /></Engine>
  </Service>
</Server>
X
  chmod 644 "$D/server.xml" "$D/logging.properties"
  $ENGINE rm -f tomcat-pqc >/dev/null 2>&1
  $ENGINE run -d --name tomcat-pqc --network none $EXTRA -v "$D/certs:/certs:ro,z" -v "$D/server.xml:/usr/local/tomcat/conf/server.xml:ro,z" \
    -v "$D/logging.properties:/usr/local/tomcat/conf/logging.properties:ro,z" "$image" catalina.sh run >/dev/null || exit 1
  # An error in the log is no reason to stop waiting: Tomcat says "Server startup in" also after a connector has failed.
  for _ in $(seq 120); do log | grep -q 'Server startup in' && break; [ -n "$($ENGINE ps -q -f name=tomcat-pqc)" ] || break; sleep 0.5; done; }
log() { $ENGINE logs tomcat-pqc 2>&1; }
state() { # "started" and the number of warnings and errors in the log
  echo "started $(log | grep -c 'Server startup in'), warnings and errors $(log | grep -cE ' (WARNING|SEVERE) ')"; }
ask() { # one handshake and one request with openssl s_client: "group, signature" when Tomcat answers, otherwise what the client sees
  local o; o=$($ENGINE run --rm --network container:tomcat-pqc $EXTRA "$CLIENT" bash -c 'printf "GET / HTTP/1.0\r\n\r\n" | timeout 10 openssl s_client -connect 127.0.0.1:8443 -servername localhost -ign_eof "$@" 2>&1' x "$@")
  if echo "$o" | grep -q 'HTTP/1.1 [0-9][0-9][0-9]'; then
    echo "$(echo "$o" | sed -n 's/^Negotiated TLS1.3 group: //p;s/^Peer Temp Key: \([^,]*\),.*/\1/p' | head -1), $(echo "$o" | sed -n 's/^Peer signature type: //p' | head -1)"
  elif echo "$o" | grep -q 'unexpected eof'; then echo "unexpected eof"
  elif echo "$o" | grep -q 'SSL alert number'; then echo "refused with an alert"
  else echo "something else: $(echo "$o" | tail -3 | tr '\n' ' ')"; fi; }
page() { # curl: exit code, group and signature
  local o; o=$($ENGINE run --rm --network container:tomcat-pqc $EXTRA "$CLIENT" bash -c 'curl -k -v -s -o /dev/null -m 10 "$@" https://localhost:8443/ 2>&1; echo "exit $?"' x "$@")
  echo "$(echo "$o" | sed -n 's/^exit /exit /p')$(echo "$o" | sed -n 's/^\* SSL connection using [^/]*\/ [^/]* \/ \([^ ]*\) \/ \(.*\)$/, \1, \2/p' | tr -d '\r')"; }
RSA=rsa_pss_rsae_sha256
OLDER=$RSA:ecdsa_secp256r1_sha256:rsa_pkcs1_sha256   # the list of a client that does not know ML-DSA

title "versions"
for i in $NEW $OLD; do echo "$i: $($ENGINE run --rm --network none $EXTRA "$i" java -version 2>&1 | head -1), $($ENGINE run --rm --network none $EXTRA "$i" catalina.sh version 2>&1 | sed -n 's/^Server version: *//p')"; done
$ENGINE run --rm --network none $EXTRA "$CLIENT" bash -c 'openssl version; curl --version | head -1'

title "1. Java's own TLS (JSSE), one RSA certificate, no groups: the key exchange needs no setting"
up "$NEW" $JSSE '' '' rsa
want "Tomcat starts" "started 1, warnings and errors 0" "$(state)"
want "client with its default list" "X25519MLKEM768, $RSA" "$(ask)"
want "client that offers only X25519MLKEM768" "X25519MLKEM768, $RSA" "$(ask -groups X25519MLKEM768)"
want "client that offers only X25519" "X25519, $RSA" "$(ask -groups X25519)"
want "curl, only X25519MLKEM768" "exit 0, X25519MLKEM768, RSASSA-PSS" "$(page --curves X25519MLKEM768)"
up "$NEW" $JSSE '' '' ec
want "the same with an EC certificate" "X25519MLKEM768, ecdsa_secp256r1_sha256" "$(ask)"
n=0; for i in $OLD; do n=$((n+1))
  title "2.$n control, a Java without X25519MLKEM768: $i"
  up "$i" $JSSE '' '' rsa
  want "client with its default list" "X25519, $RSA" "$(ask)"
  want "client that offers only X25519MLKEM768" "refused with an alert" "$(ask -groups X25519MLKEM768)"; done
[ $n = 2 ] || { echo "two controls are planned, $n given"; bad=$((bad+1)); }

title "3. JSSE with the attribute groups"
up "$NEW" $JSSE x25519,secp256r1 '' rsa
want "groups without it, client with its default list" "X25519, $RSA" "$(ask)"
want "groups without it, client that offers only X25519MLKEM768" "refused with an alert" "$(ask -groups X25519MLKEM768)"
up "$NEW" $JSSE X25519MLKEM768,x25519 '' rsa
want "groups with it, client that offers only X25519MLKEM768" "X25519MLKEM768, $RSA" "$(ask -groups X25519MLKEM768)"

title "4. the two certificates of the page with JSSE"
up "$NEW" $JSSE '' '' rsa mldsa
want "Tomcat starts" "started 1, warnings and errors 0" "$(state)"
want "client with its default list, ML-DSA first" "unexpected eof" "$(ask)"
want "client with ML-DSA at the end of its list" "X25519MLKEM768, $RSA" "$(ask -sigalgs $OLDER:mldsa65)"
want "client without ML-DSA" "X25519MLKEM768, $RSA" "$(ask -sigalgs $OLDER)"
want "curl without options" "exit 35" "$(page)"
want "curl command of the page" "exit 35" "$(page --curves X25519MLKEM768 --sigalgs ML-DSA-65)"
want "the reason in the log, only visible with the handshake logger" "yes" "$(log | grep -q 'No available authentication scheme' && echo yes || echo no)"
up "$NEW" '' '' '' rsa mldsa
want "no implementation and no listener named, client with its default list" "unexpected eof" "$(ask)"

title "5. the same two certificates with $OPENSSL"
up "$NEW" "$OPENSSL" '' "$LISTENER" rsa mldsa
want "Tomcat starts" "started 1, errors 0" "started $(log | grep -c 'Server startup in'), errors $(log | grep -c ' SEVERE ')"
want "client with its default list" "X25519MLKEM768, mldsa65" "$(ask)"
want "client without ML-DSA" "X25519MLKEM768, $RSA" "$(ask -sigalgs $OLDER)"
want "curl command of the page" "exit 0, X25519MLKEM768, id-ml-dsa-65" "$(page --curves X25519MLKEM768 --sigalgs ML-DSA-65)"
up "$NEW" "$OPENSSL" '' "$LISTENER" rsa.pem mldsa.pem
want "PEM files in place of key stores, client with its default list" "X25519MLKEM768, mldsa65" "$(ask)"
up "$NEW" '' '' "$LISTENER" rsa mldsa
want "only the listener, no implementation named: client with its default list" "X25519MLKEM768, mldsa65" "$(ask)"

echo; echo "SUMMARY planned=$PLANNED measured=$done bad=$bad"
[ "$bad" = 0 ] && [ "$done" = "$PLANNED" ]
