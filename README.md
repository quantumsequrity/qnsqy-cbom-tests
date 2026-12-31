# Two nuclei templates for old elliptic curves and Diffie-Hellman groups, tried with the TLS servers that people run

[nuclei-templates 18923](https://github.com/projectdiscovery/nuclei-templates/pull/18923) adds `tls-deprecated-elliptic-curve` and `tls-deprecated-dh-dsa`. Its author tried them with `openssl s_server`. This trial asks whether they also give the right answer with other TLS libraries: 24 servers with 11 libraries, 171 cases, two templates, so 342 answers. Tried at commit [55ff54d](https://github.com/projectdiscovery/nuclei-templates/commit/55ff54d42a801d0b96ef99f0cf4c112e6974ad4b) of 31 December 2026.

## What came out

| TLS library | cases | `dh-dsa` right | `elliptic-curve` right | with `changed.patch` |
|---|---|---|---|---|
| OpenSSL 1.0.2, 1.1.1, 3.0, 3.5 (nginx, Apache) | 33 | 33 | 31 | 33 |
| AWS-LC 4.0.0 (HAProxy) | 11 | 11 | 11 | 11 |
| BoringSSL (Envoy) | 9 | 9 | 8 | 9 |
| Go 1.26 and 1.27 (net/http, Caddy) | 17 | 17 | 17 | 17 |
| Java 17, 21, 25 | 20 | 20 | 14 | 19 |
| GnuTLS 3.7 and 3.8 | 16 | 16 | 16 | 16 |
| NSS 3.120 | 10 | 10 | 9 | 10 |
| Schannel, Windows Server 2022 and 2025 (SslStream, HTTP.sys) | 20 | 20 | 20 | 20 |
| rustls 0.23 | 11 | 11 | 8 | 11 |
| Mbed TLS 3.6 and 4.3 | 14 | 14 | 7 | 14 |
| wolfSSL 5.9 | 10 | 10 | 2 | 9 |
| all | 171 | 171 | 143 | 169 |

The result name (`no-post-quantum` or `post-quantum-available`) was right wherever `tls-deprecated-elliptic-curve` reported something. Its 28 different answers have five causes (one answer has two of them):

1. **A P-256 or Ed25519 certificate is not reported on a server with TLS 1.3 only: 10.** The template offers one signature scheme at a time and takes a ServerHello for a yes ([lines 210 to 213](https://github.com/projectdiscovery/nuclei-templates/blob/55ff54d42a801d0b96ef99f0cf4c112e6974ad4b/javascript/enumeration/ssl/tls-deprecated-elliptic-curve.yaml#L210-L213)). Java, Mbed TLS and rustls send the ServerHello before they choose a certificate. They say yes to Ed448 too, and then the template tells nothing ([line 244](https://github.com/projectdiscovery/nuclei-templates/blob/55ff54d42a801d0b96ef99f0cf4c112e6974ad4b/javascript/enumeration/ssl/tls-deprecated-elliptic-curve.yaml#L244)). That is 9 of the 10. The tenth is wolfSSL's server with `-J`: it answers every first hello with a cookie. No certificate was reported that is not there.
2. **A curve that exists only up to TLS 1.2 is missed when the server also speaks TLS 1.3: 5.** [Line 224](https://github.com/projectdiscovery/nuclei-templates/blob/55ff54d42a801d0b96ef99f0cf4c112e6974ad4b/javascript/enumeration/ssl/tls-deprecated-elliptic-curve.yaml#L224) offers all seven curves for TLS 1.3 and TLS 1.2 in one hello, and the server answers in TLS 1.3. There P-224, P-192, secp256k1 and brainpoolP256r1 "MUST NOT be offered or negotiated" ([RFC 9846, B.3.1.4](https://www.rfc-editor.org/rfc/rfc9846.html#appendix-B.3.1.4)). Seen with brainpoolP256r1, on Mbed TLS as it comes and on nginx where it is configured.
3. **P-224 is reported, but no client can use it: 8, all wolfSSL.** The same line. wolfSSL names P-224 in its HelloRetryRequest and then refuses it. `wolfssl-p224.sh` shows this with GnuTLS's client.
4. **X25519 and P-256 are missed on a server with TLS 1.2 only and a P-384 certificate: 5** (OpenSSL 1.1.1, Java 17, BoringSSL, NSS, Mbed TLS 3.6). The same line does not offer P-384, and these servers use an ECDSA certificate in TLS 1.2 only when the client offers its curve.
5. **X25519 and P-256 are reported on a Java 17 server that has only a DSA certificate: 1.** It answers a TLS 1.3 hello, but TLS 1.3 has no DSA, so no handshake can finish there. In TLS 1.2 it takes DHE only.

`changed.patch` is one way to solve 1 to 4, tried on the same servers. For 2, 3 and 4: one hello for each TLS version, and in TLS 1.2 a second try with P-256, P-384 and P-521 in the list. For 1: the length of the encrypted records after the ServerHello. One longer than 200 bytes is a certificate. One of 19 bytes, or one shorter than 50 bytes after a certificate, is an alert, and the answer was no. Java needs the second half: `java-records.sh` shows that Java 21 sends a P-384 certificate to a client that takes only ecdsa_secp256r1_sha256, and the alert after it. What stays is the server that asks for a cookie first, and 5. The patch also takes `00a1` out of `DSS_SUITES` in the other template ([line 37](https://github.com/projectdiscovery/nuclei-templates/blob/55ff54d42a801d0b96ef99f0cf4c112e6974ad4b/javascript/misconfiguration/ssl/tls-deprecated-dh-dsa.yaml#L37)): that number is `TLS_DH_RSA_WITH_AES_256_GCM_SHA384` in [IANA's list](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4), not a DSS suite.

## How it works

Every server is started on GitHub's own machine and listens on 127.0.0.1. No other host is asked. Each one is asked twice:

1. The truth: `openssl s_client` 3.5 (3.6 on Windows), one handshake for each group and TLS version, `openssl x509` for the certificates, `openssl prime` for the Diffie-Hellman modulus. "CONNECTED" means nothing, and "Cipher is NAME" also stands there when a handshake fails after the ServerHello. So in TLS 1.3 only the server's Finished message counts. In TLS 1.2 a curve counts when the server's own ServerKeyExchange message names it, because `s_client` itself ends a handshake when the certificate has a curve that it did not offer, and that is not a refusal by the server.
2. nuclei 3.11.1 from its release, with the two templates of the pull request.

A case also has to be what its name says: "TLS 1.3 only", "needs SNI" or "cookie in the HelloRetryRequest" is proved with OpenSSL first. "As it comes" means that nothing but the certificate and the port is set. For Mbed TLS and wolfSSL the server is the example program of the project.

nuclei 3.11.1 does not run JavaScript templates without a signature, so the run signs its own copy with a key that it makes itself (`nuclei -sign`). That adds one line at the end of the file.

Not tried: STARTTLS, IPv6, servers with nothing newer than TLS 1.1, certificates with ML-DSA, load balancers in hardware.

## Files

`try.py` has the servers and the cases, `ask.py` asks OpenSSL and nuclei, `count.py` puts the jobs together, `expected.json` has the 28 differences, `prepare.sh` makes the certificates, `servers/` holds the small programs for Go, Java, rustls and Windows. A job is red when an answer is missing, when a setting is not on, or when a difference is not the one in `expected.json`.

To repeat it, copy this branch into any repository on GitHub and press "Run workflow" (`.github/workflows/nuclei-tls-templates.yml`). It needs no secrets.
