# P-384 for the example CA scripts of K3s

For [k3s issue 15099](https://github.com/k3s-io/k3s/issues/15099). `k3s.patch` changes the two example scripts in `contrib/util`, `generate-custom-ca-certs.sh` and `rotate-default-ca-certs.sh`:

- their elliptic curve keys are made on P-384 (`secp384r1`),
- the variable `EC_CURVE` chooses another curve, for example `EC_CURVE=prime256v1` for the old behavior.

It fits on main at `e5d2c97f9f0038388ed808ede52df86a6d492595` (30 December 2026): `git apply k3s.patch`. The change was prepared and verified with AI. It is under the license of K3s, Apache-2.0.

## What we tried

`rancher/k3s:v1.37.4-k3s1`, one server, sqlite, OpenSSL 3.0.13, on 31 December 2026 (UTC).

| case | node | pod | five CAs | 13 leaf certificates | `openssl verify` |
|---|---|---|---|---|---|
| new cluster, released script | ready | runs | P-256, signed with RSA | P-256, signed with SHA-256 | 18 of 18 |
| new cluster, changed script | ready | runs | P-384, signed with RSA | P-256, signed with SHA-384 | 18 of 18 |
| K3s makes its own CAs, then the released script | ready | new pod runs | P-256 | P-256, signed with SHA-256 | 18 of 18 |
| K3s makes its own CAs, then the changed script | ready | new pod runs | P-384 | P-256, signed with SHA-384 | 18 of 18 |

The leaf keys stay on P-256, because K3s makes them itself. `EC_CURVE=secp521r1` gives P-521 (scripts only, no cluster), and a name that OpenSSL does not know ends with an error.

## What P-384 costs in a handshake

`cost/` measures a TLS 1.3 handshake in which both sides show a certificate, as between the API server and its clients. The key exchange is X25519MLKEM768, both sides run on one processor, and the numbers are the CPU time of both together ([run 52940152168](https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/52940152168), middle of five measurements). K3s v1.37.4 names Go 1.26.12 in its `go.mod`.

| CAs | leaf certificates | Go 1.26.12, amd64 | Go 1.26.12, arm64 | Go 1.27.5, amd64 | Go 1.27.5, arm64 |
|---|---|---|---|---|---|
| P-256 | P-256 | 1.01 ms | 0.78 ms | 0.98 ms | 1.02 ms |
| P-384 | P-256 (this change) | 2.11 ms | 1.67 ms | 2.07 ms | 2.11 ms |
| P-384 | P-384 | 3.53 ms | 2.83 ms | 3.48 ms | 3.52 ms |

The four columns are four different machines of GitHub, so compare the rows, not the columns. Go works on a faster P-384 for 1.28 ([golang/go 83950](https://github.com/golang/go/issues/83950)).

## The certificate of the supervisor after a rotation

After `k3s certificate rotate-ca` and a restart, the supervisor on port 6443 sometimes kept the certificate of the old CA, as in [issue 15160](https://github.com/k3s-io/k3s/issues/15160). It happens without the change too. One rotation each, on a fresh cluster:

| | P-256, released script | P-384, changed script |
|---|---|---|
| fixed address | 1 of 12 | 5 of 12 |
| default Docker network | 3 of 7 | 1 of 7 |
| together | 4 of 19 | 6 of 19 |

The numbers are too small to say whether the curve plays a part.

## Files

- `trial/`: the scripts. `$T` is a working folder, `$T/images/a.tar` holds the images that a server without internet needs. `new.sh` starts a new cluster with the CAs of the script ([run 53025133206](https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/53025133206)), `up.sh` starts a server, `rotate.sh` and `final.sh` rotate, `racef.sh` looks which CA signed what the supervisor serves, `certs.sh` checks every certificate.
- `results/`: what they printed.

Not tried: embedded etcd in use, several servers, agents that join with the old token, arm64, a K3s built from main.
