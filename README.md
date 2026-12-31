# Two nuclei templates for old elliptic curves and Diffie-Hellman groups, tried with the TLS servers that people run

[nuclei-templates 18923](https://github.com/projectdiscovery/nuclei-templates/pull/18923) adds `tls-deprecated-elliptic-curve` and `tls-deprecated-dh-dsa`. Its author tried them with `openssl s_server`. This trial asks whether they also give the right answer with other TLS libraries: 24 servers with 11 libraries, 133 cases, two templates, so 266 answers.

The pull request got a second commit, 55ff54d42a801d0b96ef99f0cf4c112e6974ad4b, on 31 December 2026 at 14:27 UTC. The results below are for the first one, 377659b. The run for the second one is being made.

## What came out

| TLS library | cases | `dh-dsa` right | `elliptic-curve` right | with `changed.patch` |
|---|---|---|---|---|
| OpenSSL 1.0.2, 1.1.1, 3.0, 3.5 (nginx, Apache) | 28 | 28 | 24 | 26 |
| AWS-LC 4.0.0 (HAProxy) | 8 | 8 | 7 | 7 |
| BoringSSL (Envoy) | 7 | 7 | 4 | 5 |
| Go 1.26 and 1.27 (net/http, Caddy) | 14 | 14 | 12 | 12 |
| Java 17, 21, 25 | 15 | 15 | 13 | 14 |
| GnuTLS 3.7 and 3.8 | 12 | 12 | 11 | 11 |
| NSS 3.120 | 8 | 8 | 6 | 7 |
| Schannel, Windows Server 2022 and 2025 (SslStream, HTTP.sys) | 16 | 16 | 14 | 14 |
| rustls 0.23 | 7 | 7 | 6 | 6 |
| Mbed TLS 3.6 and 4.3 | 11 | 11 | 5 | 10 |
| wolfSSL 5.9 | 7 | 7 | 2 | 5 |
| all | 133 | 133 | 104 | 117 |

The 29 different answers of `tls-deprecated-elliptic-curve` have four causes (two answers have two of them):

1. **A certificate that is only visible in TLS 1.3: 16.** The template reads it in a TLS 1.2 handshake ([lines 156 and 157](https://github.com/projectdiscovery/nuclei-templates/blob/377659b02f98a04cb0e9c54fb15b4e058a093e59/javascript/enumeration/ssl/tls-deprecated-elliptic-curve.yaml#L156-L157)). The pull request names this limit for servers with TLS 1.3 only. It is there too when TLS 1.2 is on, but X25519MLKEM768 is the only group.
2. **A curve that exists only up to TLS 1.2 is missed when the server also speaks TLS 1.3: 5.** [Line 149](https://github.com/projectdiscovery/nuclei-templates/blob/377659b02f98a04cb0e9c54fb15b4e058a093e59/javascript/enumeration/ssl/tls-deprecated-elliptic-curve.yaml#L149) offers all seven curves for TLS 1.3 and TLS 1.2 in one hello, and the server answers in TLS 1.3. There P-224, P-192, secp256k1 and brainpoolP256r1 "MUST NOT be offered or negotiated" ([RFC 8446, B.3.1.4](https://www.rfc-editor.org/rfc/rfc8446#appendix-B.3.1.4)). Seen with brainpoolP256r1, on Mbed TLS as it comes and on nginx where it is configured.
3. **P-224 is reported, but no client can use it: 5, all wolfSSL.** The same line. wolfSSL names P-224 in its HelloRetryRequest and then refuses it. `wolfssl-p224.sh` shows this with GnuTLS's client.
4. **X25519 and P-256 are missed on a server with TLS 1.2 only and a P-384 certificate: 5** (OpenSSL 1.1.1, Java 17, BoringSSL, NSS, Mbed TLS 3.6). The same line does not offer P-384, and these servers use an ECDSA certificate in TLS 1.2 only when the client offers its curve.

`changed.patch` is one way to solve 2, 3 and 4: one hello for each TLS version, and in TLS 1.2 a second try with P-256, P-384 and P-521 in the list. It was tried on the same servers. It also takes `00a1` out of `DSS_SUITES` in the other template: that number is `TLS_DH_RSA_WITH_AES_256_GCM_SHA384` in [IANA's list](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4), not a DSS suite.

## How it works

Every server is started on GitHub's own machine and listens on 127.0.0.1. No other host is asked. Each one is asked twice:

1. The truth: `openssl s_client` 3.5 (3.6 on Windows), one handshake for each curve and TLS version, and `openssl x509` for the certificates. "CONNECTED" means nothing. In TLS 1.3 only a line "Cipher is" with a name counts. In TLS 1.2 the server's own ServerKeyExchange message counts, because `s_client` itself ends a handshake when the certificate has a curve that it did not offer, and that is not a refusal by the server.
2. nuclei 3.11.1 from its release, with the two templates at commit 377659b02f98a04cb0e9c54fb15b4e058a093e59.

A case also has to be what its name says: "TLS 1.3 only", "needs SNI" or "cookie in the HelloRetryRequest" is proved with OpenSSL first. "As it comes" means that nothing but the certificate and the port is set. For Mbed TLS and wolfSSL the server is the example program of the project.

nuclei 3.11.1 does not run JavaScript templates without a signature, so the run signs its own copy with a key that it makes itself (`nuclei -sign`). That adds one line at the end of the file.

Not tried: IPv6, STARTTLS, servers with nothing newer than TLS 1.1, certificates with ML-DSA, hardware load balancers.

## Files

`try.py` has the servers and the cases, `ask.py` asks OpenSSL and nuclei, `count.py` puts the jobs together, `expected.json` has the 29 differences, `prepare.sh` makes the certificates, `servers/` holds the small programs for Go, Java, rustls and Windows. A job is red when an answer is missing, when a setting is not on, or when a difference is not the one in `expected.json`.

To repeat it, copy this branch into any repository on GitHub and press "Run workflow" (`.github/workflows/nuclei-tls-templates.yml`). It needs no secrets.
