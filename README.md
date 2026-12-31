# ghostunnel: does `peer-key` in the log find every peer that `tlsauth=no256ecc` refuses?

[Pull request 896 of ghostunnel](https://github.com/ghostunnel/ghostunnel/pull/896) writes the type of the peer's key into the log, so that an operator can see whom `GODEBUG=tlsauth=no256ecc` would cut off. This trial builds the pull request at commit `0202239` with Go 1.27.5. Clients with four certificate chains connect to it, once without the setting and once with it.

What comes out:

| client certificate | log without the setting | with `tlsauth=no256ecc` |
|---|---|---|
| leaf P-384, CA P-384 | `peer-key=ECDSA-P384` | accepted |
| leaf P-384, CA P-256 | `peer-key=ECDSA-P384` | refused |
| leaf P-384, intermediate P-256, root P-384 | `peer-key=ECDSA-P384` | refused |
| leaf P-256, CA P-384 | `peer-key=ECDSA-P256` | refused |

- The log shows the key of the peer's own certificate. The setting looks at every certificate of the chain, the root included ([the loop in Go](https://github.com/golang/go/blob/f5502b774a978526436e7e00b1ddcdd37467d183/src/crypto/tls/policy.go#L185-L192)).
- What the log says about a refusal depends on the client. With TLS 1.3, OpenSSL 3.5 keeps a certificate back that the server would not accept, and the log says `tls: client didn't provide a certificate`. With TLS 1.2, or from a ghostunnel client, the certificate is sent, and the log says `certificate chain is not allowed by GODEBUG setting tlsauth=no256ecc`.

The same run also reads the counter on the status port and tries the other direction (a ghostunnel client that checks its target), resumed sessions with TLS 1.3 and 1.2, a P-384 intermediate that is trusted by itself, `tlsauth=pq`, and three clients that have to be refused without any setting. That makes 33 cases, one line each. The job is red if one is missing or different.

To repeat it: `bash ghostunnel-peer-chain.sh`. It needs git and docker (or `ENGINE=podman`). The certificates are made new in a container without a network, and no key is printed.

Not tried: the SPIFFE Workload API, SPKI pins, PKCS#11, the key stores of Windows and macOS.
