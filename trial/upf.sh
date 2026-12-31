# upf.sh NAME ADDRESS : the same with a fixed address in the network n-NAME
docker rm -f k-$1 >/dev/null 2>&1; mkdir -p $T/$1/agent/images; cp $T/images/a.tar $T/$1/agent/images/
mkdir -p $T/$1/agent/etc/kubelet.conf.d; printf 'apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nfailCgroupV1: false\n' > $T/$1/agent/etc/kubelet.conf.d/99-cg.conf
mkdir -p $T/$1/agent/etc/containerd/config-v3.toml.d; printf '[plugins."io.containerd.cri.v1.runtime"]\n  restrict_oom_score_adj = true\n' > $T/$1/agent/etc/containerd/config-v3.toml.d/oom.toml
docker run -d --network n-$1 --ip $2 --privileged --name k-$1 --hostname k-$1 --tmpfs /run --tmpfs /var/run -v $T/$1:/var/lib/rancher/k3s rancher/k3s:v1.37.4-k3s1 server --disable=traefik,metrics-server,local-storage,servicelb --token=trialtoken >/dev/null
