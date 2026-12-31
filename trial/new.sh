# new.sh NAME SCRIPT : a new cluster that starts with the CAs that generate-custom-ca-certs.sh has made, then a pod and every certificate
H=$(cd "$(dirname "$0")" && pwd); cd $T; c=k-$1; mkdir -p $T/$1/server/tls
bash $H/sc.sh $T/$1 $2 > $1-script.log 2>&1; echo "script exit $?"
sh $H/up.sh $1; n="NOT READY"; for i in $(seq 60); do sleep 2; n=$(docker exec $c kubectl get nodes --no-headers 2>/dev/null | grep ' Ready') && break; n="NOT READY"; done; echo "node: $n"
for i in $(seq 30); do docker exec $c kubectl get serviceaccount default >/dev/null 2>&1 && break; sleep 2; done
bash $H/pod.sh $1 first
bash $H/certs.sh $T/$1/server/tls > $T/$1-certs.txt; cat $T/$1-certs.txt; echo "--- curve and signature, counted"; grep -v ' verified$' $T/$1-certs.txt | awk '{print $2, $3}' | sort | uniq -c
echo "--- the five CAs"; grep -- '-ca.crt ' $T/$1-certs.txt | awk '{print $2, $3}' | sort | uniq -c
