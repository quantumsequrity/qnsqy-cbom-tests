#!/bin/bash
# Starts 389 Directory Server the way its own container does (dscontainer).
# The first start makes the database and one user, the second one takes our
# test certificate. Ports 3389 and 3636.
set -eu
export DS_DM_PASSWORD="$ADMIN_PW" DS_SUFFIX_NAME="dc=example,dc=org"
ds() { dsconf -D "cn=Directory Manager" -w "$ADMIN_PW" ldap://localhost:3389 "$@"; }
up() {
  /usr/libexec/dirsrv/dscontainer -r > /data/start.log 2>&1 &
  # It answers a little earlier than it knows the password, so wait for the password.
  for i in $(seq 60); do ds backend suffix list > /dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
mkdir -p /data
up
ldapadd -x -H ldap://localhost:3389 -D "cn=Directory Manager" -w "$ADMIN_PW" > /dev/null <<END
dn: ou=people,dc=example,dc=org
objectClass: organizationalUnit
ou: people

dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: Example
givenName: Alice
mail: alice@example.org
userPassword: $USER_PW
END
kill %1; wait %1 || true
mkdir -p /data/tls/ca
cp "/certs/$NAME.key" /data/tls/server.key
cp "/certs/$NAME.pem" /data/tls/server.crt
cp /certs/ca.pem /data/tls/ca/ca.crt
up
ldapwhoami -x -H ldap://localhost:3389 -D "uid=alice,ou=people,dc=example,dc=org" -w "$USER_PW" > /dev/null
echo "slapd starting"
wait
