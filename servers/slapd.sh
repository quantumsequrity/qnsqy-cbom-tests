#!/bin/sh
# Starts OpenLDAP with one user. The passwords come from the environment.
# MODULES: folder with back_mdb, or empty when it is built in.
# TLS_EXTRA: more lines for the TLS part of slapd.conf.
set -eu
mkdir -p /run/try/db; cp /certs/$NAME.key /run/try/server.key; chmod 600 /run/try/server.key; cd /run/try
{
  for s in core cosine inetorgperson; do echo "include $SCHEMA/$s.schema"; done
  if [ -n "${MODULES:-}" ]; then echo "modulepath $MODULES"; echo "moduleload back_mdb"; fi
  echo "TLSCACertificateFile /certs/ca.pem"
  echo "TLSCertificateFile /certs/$NAME.pem"
  echo "TLSCertificateKeyFile /run/try/server.key"
  printf '%b' "${TLS_EXTRA:-}"
  echo "database mdb"
  echo "maxsize 10485760"
  echo 'suffix "dc=example,dc=org"'
  echo 'rootdn "cn=admin,dc=example,dc=org"'
  echo "rootpw $ADMIN_PW"
  echo "directory /run/try/db"
} > slapd.conf
cat > data.ldif <<END
dn: dc=example,dc=org
objectClass: dcObject
objectClass: organization
dc: example
o: example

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
slapadd -f slapd.conf -l data.ldif
exec slapd -f slapd.conf -h "ldap://0.0.0.0:$PORT ldaps://0.0.0.0:$TLS_PORT" -d 256
