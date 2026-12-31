#!/bin/bash
# Starts the eight directory servers. servers.sh FOLDER
# FOLDER has certs/ and env (two random passwords, made for this run).
set -eu
work=$(realpath "$1"); names=""
start() { # name, image, port outside, TLS port outside, port inside, TLS port inside, more for the TLS part, more options
  docker run -d --name "$1" --env-file "$work/env" -e NAME="$1" -e PORT="$5" -e TLS_PORT="$6" -e TLS_EXTRA="${7:-}" \
    -p "127.0.0.1:$3:$5" -p "127.0.0.1:$4:$6" -v "$work/certs:/certs:ro" ${8:-} "localhost/ldap-try:$2" > /dev/null
  names="$names $1"
}
start openldap-debian13 debian 3001 3002 3001 3002
start ds389 ds389 3003 3004 3389 3636
start samba-ad samba 3005 3006 389 636 "" --privileged
# The same server, but it follows the crypto policy of the system: "tls priority = @SYSTEM" in smb.conf.
start samba-ad-system-policy samba 3007 3008 389 636 @SYSTEM --privileged
start openldap-ubuntu2004 ubuntu2004 3009 3010 3009 3010
# This old OpenLDAP offers only the RSA key exchange until the administrator adds one of these two lines.
start openldap-centos7-ecdhe centos7 3011 3012 3011 3012 'TLSECName prime256v1\n'
start openldap-centos7-dhe centos7 3013 3014 3013 3014 'TLSDHParamFile /certs/dh.pem\n'
# And without either line, as it comes: is it refused, and by which side?
start openldap-centos7-as-installed centos7 3015 3016 3015 3016
for name in $names; do
  for i in $(seq 90); do docker logs "$name" 2>&1 | grep -q 'slapd starting' && break; sleep 1; done
  docker logs "$name" 2>&1 | grep -q 'slapd starting' || { echo "$name did not start"; docker logs "$name" 2>&1 | tail -5; exit 1; }
done
echo "all servers run"
