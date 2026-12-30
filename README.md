# etcd with ML-DSA certificates

Two questions, one job for each. The results stand in the summary of the run.

1. **Which releases work with ML-DSA certificates?** etcd (three members, client certificates required on both ports),
   etcdctl and kube-apiserver, as released, and the same etcd tags built with Go 1.27.5. ECDSA is the control.
2. **Can a running cluster move from ECDSA to ML-DSA certificates while clients write?** Three members, etcd 3.7.5.
   One client stays connected, one connects anew for each write, kube-apiserver 1.38.0 is the third writer, and a
   watcher counts. A second round leaves one member on the released build.

| File | What it does |
|---|---|
| `get.sh` | fetches the releases, checks them, builds the same tags with Go 1.27.5 |
| `certs.sh` | two CAs and the certificates for each step, needs OpenSSL 3.5 or newer |
| `versions.py` | question 1 |
| `rotate/` | question 2 |

Both jobs fail when a result is missing or is not the planned one. Keys and passwords are made for each run and thrown
away with it.
