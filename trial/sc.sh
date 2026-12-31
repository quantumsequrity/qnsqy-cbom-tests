# sc.sh CLUSTERDIR SCRIPT : run a CA script with the data directory at its real path, in an own mount namespace
unshare -m sh -c "mkdir -p /var/lib/rancher/k3s; mount --bind $1 /var/lib/rancher/k3s; bash $2"
