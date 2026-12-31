# pod.sh CLUSTER NAME : start a pod, wait, show it; the pod asks the API server with its own token and CA file
docker exec k-$1 kubectl run $2 --image=busybox:1.37 --image-pull-policy=IfNotPresent --restart=Never -- sleep 3600
docker exec k-$1 kubectl wait --for=condition=Ready pod/$2 --timeout=50s
docker exec k-$1 kubectl exec $2 -- sh -c 'echo in-pod CA certificates: $(grep -c BEGIN /var/run/secrets/kubernetes.io/serviceaccount/ca.crt)'
