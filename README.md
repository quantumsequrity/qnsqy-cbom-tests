# TiKV and PD: which TLS key exchange groups do their ports accept?

The gRPC port of TiKV (20160) speaks TLS through gRPC 1.44, with OpenSSL 3.5 inside the program. That gRPC [fixes one group, P-256](https://github.com/tikv/grpc/blob/38a9cd9d632e4eba70790525abf38674251eb2a0/src/core/tsi/ssl_transport_security.cc#L858-L867). PD is written in Go and takes the groups of the Go library. This trial shows what that means for a client.

It starts one PD and one TiKV v8.5.8 with TLS, both from the official images by digest, in a network that has only a loopback, and asks both ports.

What must come out: 15 lines "CASE ok", no "CASE BAD", and at the end `SUMMARY planned=15 measured=15 bad=0`. The job is red if one line differs or is missing.

1. A client (OpenSSL 3.5) that offers one group at a time:

| client offers | port 20160 (TiKV) | port 2379 (PD) |
|---|---|---|
| X25519MLKEM768 | refused | X25519MLKEM768 |
| X25519 | refused | X25519 |
| P-384 | refused | secp384r1 |
| P-256 | prime256v1 | prime256v1 |

2. Clients with their defaults. OpenSSL 3.5 and Go 1.27.5 reach 20160 with P-256, Go after one more round trip (HelloRetryRequest). Both reach PD with X25519MLKEM768 at once. With `GODEBUG=tlskex=no256ecc`, a [setting of December 2026](https://go.dev/blog/go-256ecc-pqc), the Go client reaches PD, but not TiKV.
3. TiKV as a client: a second TiKV gets the address of an OpenSSL server in place of PD. That server accepts all four groups and prints what it was offered: `secp256r1` alone.

The authority, the certificate and the keys are made new inside the job, live two days at most and are never printed. If TiKV does not start, the script prints the last lines of its log.

Files: `tikv-groups.sh` is the trial (docker or podman), `.github/workflows/tikv-groups.yml` starts it.
