# final.sh NAME IP SCRIPT : fresh cluster with a fixed address, own P-256 CAs, two rotations, a pod after each
cd $T; c=k-$1; r() { for i in $(seq 25); do sleep 2; docker exec $c kubectl get nodes --no-headers 2>/dev/null | grep ' Ready' && return; done; echo NOT READY; }
sh upf.sh $1 $2; r; sleep 15
for k in one two; do echo "--- rotation $k"; bash sc.sh $T/$1 $3 > $1-$k.log 2>&1; echo "script exit $?"
docker exec $c k3s certificate rotate-ca --path=/var/lib/rancher/k3s/server/rotate-ca; echo "rotate-ca exit $?"; docker restart $c >/dev/null; r; sleep 6
bash pod.sh $1 after-$k; bash certs.sh $T/$1/server/tls > $1-$k-certs.txt; awk '{print $2,$3}' $1-$k-certs.txt | sort | uniq -c; tail -1 $1-$k-certs.txt
echo "supervisor: $(openssl s_client -connect $2:6443 </dev/null 2>/dev/null | openssl x509 -noout -issuer) / server CA: $(openssl x509 -in $1/server/tls/server-ca.crt -noout -subject)"; done
