#!/bin/bash
# Makes a Samba Active Directory domain with one user. Ports 389 and 636.
set -eu
mkdir -p /tls; cp /certs/$NAME.key /tls/key.pem; cp /certs/$NAME.pem /tls/cert.pem; cp /certs/ca.pem /tls/ca.pem; chmod 600 /tls/key.pem
rm -f /etc/samba/smb.conf
# "samba-tool domain provision", but without the access rights of the file share,
# which need more than a container has. Only LDAP is used here.
python3 - > /provision.log 2>&1 <<'END' || { grep -v '^ #' /provision.log | tail -5; exit 1; }
import os, sys
import samba.provision as p
real = p.provision
p.provision = lambda *a, **k: real(*a, **{**k, "skip_sysvolacl": True})
from samba.netcmd.main import samba_tool
tls = {"enabled": "yes", "keyfile": "/tls/key.pem", "certfile": "/tls/cert.pem", "cafile": "/tls/ca.pem"}
if os.environ.get("TLS_EXTRA"):
    tls["priority"] = os.environ["TLS_EXTRA"]
sys.exit(samba_tool("domain", "provision", "--realm=EXAMPLE.ORG", "--domain=EXAMPLE", "--server-role=dc", "--host-name=DC1", "--dns-backend=NONE",
                    "--use-rfc2307", "--adminpass=Aa1-" + os.environ["ADMIN_PW"], *[f"--option=tls {k} = {v}" for k, v in tls.items()]) or 0)
END
samba-tool user create alice "Aa1-$USER_PW" --given-name=Alice --surname=Example --mail-address=alice@example.org > /dev/null
# Only the LDAP part: the Kerberos part would need a realm in krb5.conf, and takes everything down without one.
samba -F --no-process-group --option="server services = ldap" > /samba.log 2>&1 &
for i in $(seq 30); do
  if (exec 3<>/dev/tcp/127.0.0.1/636) 2>/dev/null; then echo "slapd starting"; wait; exit 1; fi
  sleep 1
done
echo "Samba does not listen"; tail -5 /samba.log /var/log/samba/log.samba
exit 1
