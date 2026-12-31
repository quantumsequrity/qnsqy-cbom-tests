# racef.sh NAME ADDRESS SCRIPT : fresh cluster (own P-256 CAs), one rotation, restart, then: which CA signed what the supervisor serves?
cd $T; mkdir -p $1; sh upf.sh $1 $2; r() { for i in $(seq 20); do sleep 2; docker exec k-$1 kubectl get nodes --no-headers 2>/dev/null | grep -q ' Ready' && return 0; done; echo "$1 not ready"; return 1; }
r $1; sleep 15; bash sc.sh $T/$1 $3 >/dev/null 2>&1; docker exec k-$1 k3s certificate rotate-ca --path=/var/lib/rancher/k3s/server/rotate-ca >/dev/null; docker restart k-$1 >/dev/null; r $1; sleep 12
ip=$2
i=$(openssl s_client -connect $ip:6443 </dev/null 2>/dev/null | openssl x509 -noout -issuer); w=$(openssl x509 -in $1/server/tls/server-ca.crt -noout -subject); c=$(openssl x509 -in $1/server/tls/server-ca.crt -noout -text | awk '/NIST CURVE/{print $3}')
[ "${i#issuer=}" = "${w#subject=}" ] && v=NEW-CA || v=OLD-CA; echo "$1 $c supervisor serves a certificate of: $v ($i, server CA $w)"
