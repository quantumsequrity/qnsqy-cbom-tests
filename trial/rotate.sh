# rotate.sh CLUSTER SCRIPT TAG
c=k-$1; cd $T; docker exec $c openssl version >/dev/null 2>&1
bash sc.sh $T/$1 $2 > $1-$3.log 2>&1; echo "$1 $3: script exit $?"; tail -3 $1-$3.log
docker exec $c k3s certificate rotate-ca --path=/var/lib/rancher/k3s/server/rotate-ca; echo "$1 $3: rotate-ca exit $?"
docker restart $c >/dev/null; for i in $(seq 12); do sleep 3; docker exec $c kubectl get nodes --no-headers 2>/dev/null | grep ' Ready' && break; done
docker exec $c kubectl -n kube-system rollout restart deploy/coredns; docker exec $c kubectl -n kube-system rollout status deploy/coredns --timeout=40s | tail -1
bash pod.sh $1 after-$3; docker exec $c kubectl get pods -A --no-headers | grep -v helm-install
bash certs.sh $T/$1/server/tls | awk '{print $2,$3}' | sort | uniq -c
