#!/bin/bash
# The runs, one after the other. runs.sh WORK KEYCLOAK
# JAVA21, JAVA21EA and JAVA25 are the folders of the three Java versions.
set -u
work=$1; keycloak=$2; feature=--features=tls-hybrid-key-exchange
here=$(dirname "$(realpath "$0")")
# The list of the feature, with two finite field groups added at its end.
more=-Djdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,x25519,secp256r1,x448,secp384r1,secp521r1,ffdhe2048,ffdhe3072
run() { # Java folder, name, JVM options, options for kc.sh
  local java=$1 name=$2 jvm=$3; shift 3
  echo "::group::$name"
  JAVA_HOME=$java JAVA_OPTS_APPEND=$jvm timeout 300 python3 -I "$here/drive.py" "$work" "$keycloak" "$name" "$@" || echo "$name: ended with $?"
  echo "::endgroup::"
}
run "$JAVA21"   21.0.13.1 ""
run "$JAVA21"   21.0.13.1+feature "" $feature
run "$JAVA21EA" 21.0.14-ea ""
run "$JAVA21EA" 21.0.14-ea+feature "" $feature
run "$JAVA25"   25.0.5.1 ""
run "$JAVA25"   25.0.5.1+feature "" $feature
run "$JAVA25"   25.0.5.1+feature+ffdhe "$more" $feature
