# Four default group lists of OpenSSL: what clients and servers get

Run: https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/52978095002

Cases planned 904, measured 904. Bytes on the wire and trace of OpenSSL differ in 0. Handshakes that did not complete: 0.

|  | Default list | Where |
|---|---|---|
| A | `?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072` | master at the base of pull request 34804, cc59d184 |
| B | `?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*secp384r1:?X448:?secp521r1 / ?*X25519:?secp256r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072` | [pull request 34804](https://github.com/openssl/openssl/pull/34804), 3acb3c4a |
| C | `?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*secp384r1:?X25519:?secp256r1:?X448:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072` | the proposal in its review, applied to 3acb3c4a |
| D | `?*X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?curveSM2MLKEM768 / ?*X25519:?secp256r1:?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072` | [pull request 34847](https://github.com/openssl/openssl/pull/34847), 3ba24f7d, which starts at the newer master 94d676fa |

`*` = a key share is sent, `/` = the next tuple. **Bold** = not the same as with list A. "One more round trip" = the server sent a HelloRetryRequest.

## 1. Clients that talk to a server with list A, B, C or D

`openssl s_server` with its defaults. Between the groups of one tuple the order of the client counts.

| Clients | Key shares they send | A | B | C | D |
|---|---|---|---|---|---|
| OpenSSL 1.1.1w; OpenSSL 3.0.22; curl 7.74.0 with OpenSSL 1.1.1w (Debian 11); curl 7.88.1 with OpenSSL 3.0.22 (Debian 12); curl 7.68.0 with OpenSSL 1.1.1f (Ubuntu 20.04); curl 7.81.0 with OpenSSL 3.0.2 (Ubuntu 22.04); curl 8.5.0 with OpenSSL 3.0.13 (Ubuntu 24.04); Node.js 18.20.8 with OpenSSL 3.0.16; Node.js 20.20.2 with OpenSSL 3.0.19; Python 3.9.25 with OpenSSL 3.0.17; OpenSSL 3.4.8 | X25519 | X25519 | **X448, one more round trip** | X25519 | X25519 |
| OpenSSL 3.5.10; curl 8.14.1 with OpenSSL 3.5.10 (Debian 13); curl 8.18.0 with OpenSSL 3.5.5 (Ubuntu 26.04); Go 1.24.13; Go 1.26.11; Java 25.0.5.1; Java 27.0.1.1; Node.js 22.24.0 with OpenSSL 3.5.10; Node.js 24.24.0 with OpenSSL 3.5.10; Node.js 26.15.1 with OpenSSL 3.5.10; Python 3.14.11 with OpenSSL 3.5.10; OpenSSL 3.6.5; OpenSSL 4.0.4; OpenSSL 4.1.1; BoringSSL 0.20261208.0; Google Chrome 159.0.8154.58; URLSession of macOS 26 (26.7.3); URLSession of macOS 27 (27.0.1) | X25519MLKEM768 + X25519 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| GnuTLS 3.7.9; GnuTLS 3.8.9; GnuTLS 3.8.12 | P-256 + X25519 | P-256 | **P-384, one more round trip** | P-256 | P-256 |
| NSS 3.110; xh 0.26.3 (rustls) | X25519 | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip |
| BoringSSL of Android 14; Mbed TLS 3.6.8; Java 11.0.33.1; curl.exe of Windows Server 2022, default order (curl 8.21.0 with Schannel); .NET on Windows Server 2022, default order (.NET 10.0.16); curl of macOS 15 (curl 8.7.1 with SecureTransport); URLSession of macOS 15 (15.8.3); curl of macOS 26 (curl 8.7.1 with SecureTransport); curl of macOS 27 (curl 8.7.1 with SecureTransport) | X25519 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| wolfSSL 5.9.4 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| OpenSSL 3.5.10 with `-groups *P-384:X25519:P-256`; Go 1.27.5 with `GODEBUG=tlsmlkem=0` | P-384 | X25519, one more round trip | **P-384** | **P-384** | **P-384** |
| OpenSSL 3.5.10 with `-groups *SecP384r1MLKEM1024:X25519MLKEM768` | SecP384r1MLKEM1024 | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | **SecP384r1MLKEM1024** |
| OpenSSL 3.5.10 with `-groups *X25519MLKEM768:*P-384:*X25519:P-256:P-521`; Mozilla Firefox 164.0a1 | X25519MLKEM768 + P-384 + X25519 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Go 1.23.12 | X25519Kyber768Draft00 + X25519 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| Go 1.26.12; Go 1.27.5; Go 1.27.5 with `GODEBUG=tlskex=no256ecc`; rustls 0.23.49 | X25519MLKEM768 + P-384 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Java 1.8.0_514 | P-256 | P-256 | **P-384, one more round trip** | P-256 | P-256 |
| Java 17.0.21.1; Java 21.0.13.1; Java 25.0.4.1 | X25519 + P-256 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| Mozilla Firefox 162.0 | X25519MLKEM768 + X25519 + P-256 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| curl.exe of Windows Server 2022, order of GitHub's image (curl 8.21.0 with Schannel); .NET on Windows Server 2022, order of GitHub's image (.NET 10.0.16) | P-384 | P-256, one more round trip | **P-384** | **P-384** | **P-384** |
| curl.exe of Windows Server 2025, order of GitHub's image (curl 8.21.0 with Schannel); .NET on Windows Server 2025, order of GitHub's image (.NET 10.0.16) | P-384 + P-256 | P-256 | **P-384** | **P-384** | **P-384** |
| curl.exe of Windows Server 2025, default order (curl 8.21.0 with Schannel); .NET on Windows Server 2025, default order (.NET 10.0.16) | X25519 + P-256 + P-384 | X25519 | **P-384** | X25519 | X25519 |

The same with `-serverpref`: the order of the server counts.

| Clients | Key shares they send | A | B | C | D |
|---|---|---|---|---|---|
| OpenSSL 1.1.1w; OpenSSL 3.0.22; curl 7.74.0 with OpenSSL 1.1.1w (Debian 11); curl 7.88.1 with OpenSSL 3.0.22 (Debian 12); curl 7.68.0 with OpenSSL 1.1.1f (Ubuntu 20.04); curl 7.81.0 with OpenSSL 3.0.2 (Ubuntu 22.04); curl 8.5.0 with OpenSSL 3.0.13 (Ubuntu 24.04); BoringSSL of Android 14; Mbed TLS 3.6.8; Java 11.0.33.1; Node.js 18.20.8 with OpenSSL 3.0.16; Node.js 20.20.2 with OpenSSL 3.0.19; Python 3.9.25 with OpenSSL 3.0.17; OpenSSL 3.4.8; curl.exe of Windows Server 2022, default order (curl 8.21.0 with Schannel); .NET on Windows Server 2022, default order (.NET 10.0.16); curl of macOS 15 (curl 8.7.1 with SecureTransport); URLSession of macOS 15 (15.8.3); curl of macOS 26 (curl 8.7.1 with SecureTransport); curl of macOS 27 (curl 8.7.1 with SecureTransport) | X25519 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| OpenSSL 3.5.10; curl 8.14.1 with OpenSSL 3.5.10 (Debian 13); curl 8.18.0 with OpenSSL 3.5.5 (Ubuntu 26.04); Go 1.24.13; Go 1.26.11; Java 25.0.5.1; Java 27.0.1.1; Node.js 22.24.0 with OpenSSL 3.5.10; Node.js 24.24.0 with OpenSSL 3.5.10; Node.js 26.15.1 with OpenSSL 3.5.10; Python 3.14.11 with OpenSSL 3.5.10; OpenSSL 3.6.5; OpenSSL 4.0.4; OpenSSL 4.1.1; BoringSSL 0.20261208.0; Google Chrome 159.0.8154.58; URLSession of macOS 26 (26.7.3); URLSession of macOS 27 (27.0.1) | X25519MLKEM768 + X25519 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| GnuTLS 3.7.9; GnuTLS 3.8.9; GnuTLS 3.8.12 | P-256 + X25519 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| NSS 3.110; xh 0.26.3 (rustls) | X25519 | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip |
| wolfSSL 5.9.4 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| OpenSSL 3.5.10 with `-groups *P-384:X25519:P-256`; Go 1.27.5 with `GODEBUG=tlsmlkem=0` | P-384 | X25519, one more round trip | **P-384** | **P-384** | **P-384** |
| OpenSSL 3.5.10 with `-groups *SecP384r1MLKEM1024:X25519MLKEM768` | SecP384r1MLKEM1024 | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | X25519MLKEM768, one more round trip | **SecP384r1MLKEM1024** |
| OpenSSL 3.5.10 with `-groups *X25519MLKEM768:*P-384:*X25519:P-256:P-521`; Mozilla Firefox 164.0a1 | X25519MLKEM768 + P-384 + X25519 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Go 1.23.12 | X25519Kyber768Draft00 + X25519 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| Go 1.26.12; Go 1.27.5; Go 1.27.5 with `GODEBUG=tlskex=no256ecc`; rustls 0.23.49 | X25519MLKEM768 + P-384 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Java 1.8.0_514 | P-256 | P-256 | **P-384, one more round trip** | P-256 | P-256 |
| Java 17.0.21.1; Java 21.0.13.1; Java 25.0.4.1 | X25519 + P-256 | X25519 | **P-384, one more round trip** | X25519 | X25519 |
| Mozilla Firefox 162.0 | X25519MLKEM768 + X25519 + P-256 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| curl.exe of Windows Server 2022, order of GitHub's image (curl 8.21.0 with Schannel); .NET on Windows Server 2022, order of GitHub's image (.NET 10.0.16) | P-384 | P-256, one more round trip | **P-384** | **P-384** | **P-384** |
| curl.exe of Windows Server 2025, order of GitHub's image (curl 8.21.0 with Schannel); .NET on Windows Server 2025, order of GitHub's image (.NET 10.0.16) | P-384 + P-256 | P-256 | **P-384** | **P-384** | P-256 |
| curl.exe of Windows Server 2025, default order (curl 8.21.0 with Schannel); .NET on Windows Server 2025, default order (.NET 10.0.16) | X25519 + P-256 + P-384 | X25519 | **P-384** | **P-384** | X25519 |

## 2. TLS 1.2: clients without TLS 1.3, or with an option that switches it off

The order of the client counts (default):

| Clients | A | B | C | D |
|---|---|---|---|---|
| OpenSSL 1.0.2g; GnuTLS 3.7.9; Java 1.8.0_514 | P-256 | P-256 | P-256 | P-256 |
| OpenSSL 1.1.1w; OpenSSL 3.0.22; OpenSSL 3.5.10; Go 1.26.11; Java 11.0.33.1; curl.exe of Windows Server 2022, default order (curl 8.21.0 with Schannel); curl.exe of Windows Server 2025, default order (curl 8.21.0 with Schannel); curl of macOS 15 (curl 8.7.1 with SecureTransport); curl of macOS 26 (curl 8.7.1 with SecureTransport); curl of macOS 27 (curl 8.7.1 with SecureTransport) | X25519 | X25519 | X25519 | X25519 |
| OpenSSL 3.5.10 with `-tls1_2 -groups P-384:X25519:P-256`; Go 1.26.12; curl.exe of Windows Server 2022, order of GitHub's image (curl 8.21.0 with Schannel); curl.exe of Windows Server 2025, order of GitHub's image (curl 8.21.0 with Schannel) | P-384 | P-384 | P-384 | P-384 |
| OpenSSL 3.5.10 with `-tls1_2 -groups P-521:P-384:X25519:P-256` | P-521 | P-521 | P-521 | P-521 |

The order of the server counts (`-serverpref`):

| Clients | A | B | C | D |
|---|---|---|---|---|
| OpenSSL 1.0.2g; Java 1.8.0_514; curl.exe of Windows Server 2022, order of GitHub's image (curl 8.21.0 with Schannel); curl.exe of Windows Server 2025, order of GitHub's image (curl 8.21.0 with Schannel) | P-256 | **P-384** | **P-384** | P-256 |
| OpenSSL 1.1.1w; OpenSSL 3.0.22; OpenSSL 3.5.10; GnuTLS 3.7.9; OpenSSL 3.5.10 with `-tls1_2 -groups P-384:X25519:P-256`; OpenSSL 3.5.10 with `-tls1_2 -groups P-521:P-384:X25519:P-256`; Go 1.26.11; Go 1.26.12; Java 11.0.33.1; curl.exe of Windows Server 2022, default order (curl 8.21.0 with Schannel); curl.exe of Windows Server 2025, default order (curl 8.21.0 with Schannel); curl of macOS 15 (curl 8.7.1 with SecureTransport); curl of macOS 26 (curl 8.7.1 with SecureTransport); curl of macOS 27 (curl 8.7.1 with SecureTransport) | X25519 | **P-384** | **P-384** | X25519 |

## 3. A client with list A, B, C or D that talks to a server

- A: first message 1572 bytes, key shares X25519MLKEM768 + X25519
- B: first message 1673 bytes, key shares X25519MLKEM768 + P-384 + X25519
- C: first message 1637 bytes, key shares X25519MLKEM768 + P-384
- D: first message 1574 bytes, key shares X25519MLKEM768 + X25519

`openssl s_client` with its defaults and the name localhost.

| Server | TLS | A | B | C | D |
|---|---|---|---|---|---|
| nginx 1.10.3 with OpenSSL 1.0.2g | 1.2 | P-256 | P-256 | P-256 | P-256 |
| nginx 1.10.3 with OpenSSL 1.0.2g | 1.2 with `-tls1_2` | P-256 | P-256 | P-256 | P-256 |
| nginx 1.24.0 with OpenSSL 1.1.1w | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| nginx 1.24.0 with OpenSSL 1.1.1w | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| nginx 1.28.0 with OpenSSL 3.0.17 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| nginx 1.28.0 with OpenSSL 3.0.17 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| nginx 1.30.9 with OpenSSL 3.5.10 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| nginx 1.30.9 with OpenSSL 3.5.10 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| nginx 1.28.0 with OpenSSL 3.0.17 and ssl_ecdh_curve secp384r1 | 1.3 | P-384, one more round trip | **P-384** | **P-384** | P-384, one more round trip |
| nginx 1.28.0 with OpenSSL 3.0.17 and ssl_ecdh_curve secp384r1 | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| nginx 1.28.0 with OpenSSL 3.0.17 and ssl_ecdh_curve X25519:prime256v1 | 1.3 | X25519 | X25519 | **X25519, one more round trip** | X25519 |
| nginx 1.28.0 with OpenSSL 3.0.17 and ssl_ecdh_curve X25519:prime256v1 | 1.2 with `-tls1_2` | X25519 | X25519 | X25519 | X25519 |
| nginx 1.30.9 with OpenSSL 3.5.10 and ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1 | 1.3 | P-384, one more round trip | **P-384** | **P-384** | **SecP384r1MLKEM1024, one more round trip** |
| nginx 1.30.9 with OpenSSL 3.5.10 and ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1 | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| Apache httpd 2.4.65 with OpenSSL 3.0.16 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| Apache httpd 2.4.65 with OpenSSL 3.0.16 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Apache httpd 2.4.72 with OpenSSL 3.5.10 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Apache httpd 2.4.72 with OpenSSL 3.5.10 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| HAProxy 2.8.15 with OpenSSL 3.0.17 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| HAProxy 2.8.15 with OpenSSL 3.0.17 | 1.2 with `-tls1_2` | X25519 | X25519 | X25519 | X25519 |
| HAProxy 3.4.11 with OpenSSL 3.5.10 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| HAProxy 3.4.11 with OpenSSL 3.5.10 | 1.2 with `-tls1_2` | X25519 | X25519 | X25519 | X25519 |
| Go 1.23.12 | 1.3 | X25519 | X25519 | **P-384** | X25519 |
| Go 1.23.12 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Go 1.26.11 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Go 1.26.11 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Go 1.26.12 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Go 1.26.12 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Go 1.27.5 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Go 1.27.5 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Java 17.0.21.1 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| Java 17.0.21.1 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Java 21.0.13.1 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| Java 21.0.13.1 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Java 25.0.5.1 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Java 25.0.5.1 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| Node.js 18.20.8 with OpenSSL 3.0.16 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| Node.js 18.20.8 with OpenSSL 3.0.16 | 1.2 with `-tls1_2` | X25519 | X25519 | X25519 | X25519 |
| Node.js 24.24.0 with OpenSSL 3.5.10 | 1.3 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| Node.js 24.24.0 with OpenSSL 3.5.10 | 1.2 with `-tls1_2` | X25519 | X25519 | X25519 | X25519 |
| GnuTLS 3.7.9 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| GnuTLS 3.7.9 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| GnuTLS 3.8.9 | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| GnuTLS 3.8.9 | 1.2 with `-tls1_2` | X25519 | **P-384** | **P-384** | X25519 |
| .NET SslStream on Windows Server 2022, order of GitHub's image (.NET 10.0.16) | 1.3 | P-384, one more round trip | **P-384** | **P-384** | P-384, one more round trip |
| .NET SslStream on Windows Server 2022, order of GitHub's image (.NET 10.0.16) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| http.sys on Windows Server 2022, order of GitHub's image (10.0.20348.6019) | 1.3 | P-384, one more round trip | **P-384** | **P-384** | P-384, one more round trip |
| http.sys on Windows Server 2022, order of GitHub's image (10.0.20348.6019) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| .NET SslStream on Windows Server 2022, default order (.NET 10.0.16) | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| .NET SslStream on Windows Server 2022, default order (.NET 10.0.16) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| http.sys on Windows Server 2022, default order (10.0.20348.6019) | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| http.sys on Windows Server 2022, default order (10.0.20348.6019) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| .NET SslStream on Windows Server 2025, order of GitHub's image (.NET 10.0.16) | 1.3 | P-384, one more round trip | **P-384** | **P-384** | P-384, one more round trip |
| .NET SslStream on Windows Server 2025, order of GitHub's image (.NET 10.0.16) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| http.sys on Windows Server 2025, order of GitHub's image (10.0.26100.34034) | 1.3 | P-384, one more round trip | **P-384** | **P-384** | P-384, one more round trip |
| http.sys on Windows Server 2025, order of GitHub's image (10.0.26100.34034) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| .NET SslStream on Windows Server 2025, default order (.NET 10.0.16) | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| .NET SslStream on Windows Server 2025, default order (.NET 10.0.16) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |
| http.sys on Windows Server 2025, default order (10.0.26100.34034) | 1.3 | X25519 | **P-384** | **P-384** | X25519 |
| http.sys on Windows Server 2025, default order (10.0.26100.34034) | 1.2 with `-tls1_2` | P-384 | P-384 | P-384 | P-384 |

## 4. Work of the server for one key exchange, all on one machine

AMD EPYC 9V74 80-Core Processor

| Build of list A | Group | `openssl speed`, one encapsulation, µs | processor time of `s_server` for one handshake, µs |
|---|---|---|---|
| default | X25519 | 49 | 311 |
| default | P-256 | 70 | 337 |
| default | P-384 | 1445 | 1789 |
| default | X448 | 341 | 609 |
| default | X25519MLKEM768 | 54 | 341 |
| default | SecP384r1MLKEM1024 | 1451 | 1843 |
| enable-ec_nistp_64_gcc_128 | X25519 | 49 | 295 |
| enable-ec_nistp_64_gcc_128 | P-256 | 69 | 330 |
| enable-ec_nistp_64_gcc_128 | P-384 | 610 | 839 |
| enable-ec_nistp_64_gcc_128 | X448 | 341 | 610 |
| enable-ec_nistp_64_gcc_128 | X25519MLKEM768 | 54 | 357 |
| enable-ec_nistp_64_gcc_128 | SecP384r1MLKEM1024 | 589 | 903 |

## 5. Handshakes that did not complete

None.

## 6. Versions

|  | Name in the cases | It says | Image | Groups it offers |
|---|---|---|---|---|
| client | openssl-1.0.2 | OpenSSL 1.0.2g  1 Mar 2016 | `ubuntu:16.04@sha256:1f1a2d56de1d604801a9671f301190704c25d604a416f59e03c04f5c6ffee0d6` | P-256, P-521, brainpoolP512r1, brainpoolP384r1, P-384, brainpoolP256r1, group 22, group 14, group 13, group 11, group 12, group 9, group 10 |
| client | openssl-1.1.1 | OpenSSL 1.1.1w  11 Sep 2023 | `debian:11-slim@sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd` | X25519, P-256, X448, P-521, P-384 |
| client | openssl-3.0 | OpenSSL 3.0.22 25 Aug 2026 (Library: OpenSSL 3.0.22 25 Aug 2026) | `debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | openssl-3.5 | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | curl-debian-11 | curl 7.74.0 (x86_64-pc-linux-gnu) libcurl/7.74.0 OpenSSL/1.1.1w zlib/1.2.11 brotli/1.0.9 libidn2/2.3.0 libpsl/0.21.0 (+libidn2/2.3.0) libssh2/1.9.0 nghttp2/1.43 | `debian:11-slim@sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd` | X25519, P-256, X448, P-521, P-384 |
| client | curl-debian-12 | curl 7.88.1 (x86_64-pc-linux-gnu) libcurl/7.88.1 OpenSSL/3.0.22 zlib/1.2.13 brotli/1.0.9 zstd/1.5.4 libidn2/2.3.3 libpsl/0.21.2 (+libidn2/2.3.3) libssh2/1.10.0  | `debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | curl-debian-13 | curl 8.14.1 (x86_64-pc-linux-gnu) libcurl/8.14.1 OpenSSL/3.5.10 zlib/1.3.1 brotli/1.1.0 zstd/1.5.7 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.64.0 ngh | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | curl-ubuntu-20.04 | curl 7.68.0 (x86_64-pc-linux-gnu) libcurl/7.68.0 OpenSSL/1.1.1f zlib/1.2.11 brotli/1.0.7 libidn2/2.2.0 libpsl/0.21.0 (+libidn2/2.2.0) libssh/0.9.3/openssl/zlib  | `ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214` | X25519, P-256, X448, P-521, P-384 |
| client | curl-ubuntu-22.04 | curl 7.81.0 (x86_64-pc-linux-gnu) libcurl/7.81.0 OpenSSL/3.0.2 zlib/1.2.11 brotli/1.0.9 zstd/1.4.8 libidn2/2.3.2 libpsl/0.21.0 (+libidn2/2.3.2) libssh/0.9.6/ope | `ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | curl-ubuntu-24.04 | curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 (+libidn2/2.3.7) libssh/0.10.6/openss | `ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | curl-ubuntu-26.04 | curl 8.18.0 (x86_64-pc-linux-gnu) libcurl/8.18.0 OpenSSL/3.5.5 zlib/1.3.1 brotli/1.2.0 zstd/1.5.7 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.68.0 libr | `ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | gnutls-3.7 | gnutls-cli 3.7.9 | `debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` | P-256, P-384, P-521, X25519, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | gnutls-3.8.9 | gnutls-cli 3.8.9 | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | P-256, P-384, P-521, X25519, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | gnutls-3.8-ubuntu-26.04 | gnutls-cli 3.8.12 | `ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd` | P-256, P-384, P-521, X25519, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | nss | NSS 2:3.110-1+deb13u5 | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | X25519, P-256, P-384, P-521, X25519MLKEM768, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | boringssl-android-14 | BoringSSL 14.0.0+r45-2 | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | X25519, P-256, P-384 |
| client | mbedtls-3.6 | build version: Mbed TLS 3.6.8 (build 50726912) | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` | X25519, P-256, P-384, X448, P-521, brainpoolP256r1, brainpoolP384r1, brainpoolP512r1, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | wolfssl | wolfSSL 5.9.4 | `alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` | X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, P-521, P-384, P-256, X25519, group 21, ffdhe2048 |
| client | share-p384 | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | P-384, X25519, P-256 |
| client | share-mlkem1024 | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | SecP384r1MLKEM1024, X25519MLKEM768 |
| client | shares-firefox-164 | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | X25519MLKEM768, P-384, X25519, P-256, P-521 |
| client | tls1.2-p384-first | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | P-384, X25519, P-256 |
| client | tls1.2-p521-first | OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026) | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` | P-521, P-384, X25519, P-256 |
| client | go-1.23.12 | go1.23.12 | `golang:1.23.12-alpine@sha256:383395b794dffa5b53012a212365d40c8e37109a626ca30d6151c8348d380b5f` | X25519Kyber768Draft00, X25519, P-256, P-384, P-521 |
| client | go-1.24.13 | go1.24.13 | `golang:1.24.13-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191` | X25519MLKEM768, X25519, P-256, P-384, P-521 |
| client | go-1.26.11 | go1.26.11 | `golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384, P-521 |
| client | go-1.26.12 | go1.26.12 | `golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 |
| client | go-1.27.5 | go1.27.5 | `golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519, P-256 |
| client | go-1.27.5-tlsmlkem0 | go1.27.5 | `golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa` | P-384, P-521, X25519, P-256 |
| client | go-1.27.5-no256ecc | go1.27.5 | `golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa` | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521 |
| client | java-8 | Java 1.8.0_514, Temurin | `eclipse-temurin:8u514-b01-jre-noble@sha256:38b3e9d4502b41b7121d487d21d9ecaec97a785f3db956d5016234f621e9b72a` | P-256, P-384, P-521, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-11 | Java 11.0.33.1, Eclipse Adoptium | `eclipse-temurin:11.0.33.1_1-jre-noble@sha256:f2b938d7433b93447f3382ab3b8944dead84eac8f007ac169d91a086ae7b5be4` | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-17 | Java 17.0.21.1, Eclipse Adoptium | `eclipse-temurin:17.0.21.1_2-jre-noble@sha256:f6a19c1962bad247c71c7a265ea3bd4798a09791fd09b5b43ef91cca6c70902e` | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-21 | Java 21.0.13.1, Eclipse Adoptium | `eclipse-temurin:21.0.13.1_2-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7` | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-25.0.4 | Java 25.0.4.1, Eclipse Adoptium | `eclipse-temurin:25.0.4.1_1-jre-noble@sha256:ce8543ddd3070ccbeaac2106a74c9387ddeb8d47a1c43348345715c1ef245c7f` | X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-25.0.5 | Java 25.0.5.1, Eclipse Adoptium | `eclipse-temurin:25.0.5.1_2-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb` | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | java-27 | Java 27.0.1.1, Eclipse Adoptium | `eclipse-temurin:27.0.1.1_4-jre-resolute@sha256:76868e7c0f4a3fe21d1a86c2736fc2d0cf0e486b5164a0ca05e2c7044f9bbcab` | X25519MLKEM768, X25519, P-256, P-384, P-521, X448, ffdhe2048, ffdhe3072, ffdhe4096 |
| client | node-18 | Node.js v18.20.8, OpenSSL 3.0.16 | `node:18.20.8-bookworm-slim@sha256:f9ab18e354e6855ae56ef2b290dd225c1e51a564f87584b9bd21dd651838830e` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | node-20 | Node.js v20.20.2, OpenSSL 3.0.19 | `node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | node-22 | Node.js v22.24.0, OpenSSL 3.5.10 | `node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | node-24 | Node.js v24.24.0, OpenSSL 3.5.10 | `node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | node-26 | Node.js v26.15.1, OpenSSL 3.5.10 | `node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | python-3.9 | Python 3.9.25 OpenSSL 3.0.17 1 Jul 2025 | `python:3.9.25-slim-bookworm@sha256:a02e9c5406c416c504d6c9a1a306ff4080c3173f1008d192f953bd20382a2d5c` | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | python-3.14 | Python 3.14.11 OpenSSL 3.5.10 1 Dec 2026 | `python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0` | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | openssl-3.4.8 | OpenSSL 3.4.8 29 Sep 2026 (Library: OpenSSL 3.4.8 29 Sep 2026) | on the machine | X25519, P-256, X448, P-521, P-384, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 |
| client | openssl-3.6.5 | OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026) | on the machine | X25519MLKEM768, X25519, P-256, X448, P-384, P-521, ffdhe2048, ffdhe3072 |
| client | openssl-4.0.4 | OpenSSL 4.0.4 1 Dec 2026 (Library: OpenSSL 4.0.4 1 Dec 2026) | on the machine | X25519MLKEM768, SecP256r1MLKEM768, curveSM2MLKEM768, X25519, P-256, X448, P-384, P-521, curveSM2, ffdhe2048, ffdhe3072 |
| client | openssl-4.1.1 | OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026) | on the machine | X25519MLKEM768, SecP256r1MLKEM768, curveSM2MLKEM768, X25519, P-256, X448, P-384, P-521, curveSM2, ffdhe2048, ffdhe3072 |
| client | boringssl | BoringSSL 0.20261208.0 | on the machine | X25519MLKEM768, X25519, P-256, P-384 |
| client | rustls-xh | xh 0.26.3 | on the machine | X25519, P-256, P-384, X25519MLKEM768 |
| client | rustls | rustls 0.23.49 | on the machine | X25519MLKEM768, P-384, X25519, P-256 |
| client | chrome | Google Chrome 159.0.8154.58 | on the machine | X25519MLKEM768, X25519, P-256, P-384 |
| client | firefox | Mozilla Firefox 162.0 | on the machine | X25519MLKEM768, X25519, P-256, P-384, P-521 |
| client | firefox-164 | Mozilla Firefox 164.0a1 | on the machine | X25519MLKEM768, P-384, X25519, P-256, P-521 |
| client | windows-2022-curl | curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP | on the machine | P-384, P-256 |
| client | windows-2022-net | .NET 10.0.16 | on the machine | P-384, P-256 |
| client | windows-2022-default-curl | curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP | on the machine | X25519, P-256, P-384 |
| client | windows-2022-default-net | .NET 10.0.16 | on the machine | X25519, P-256, P-384 |
| client | windows-2025-curl | curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP | on the machine | P-384, P-256 |
| client | windows-2025-net | .NET 10.0.16 | on the machine | P-384, P-256 |
| client | windows-2025-default-curl | curl 8.21.0 (Windows) libcurl/8.21.0 Schannel zlib/1.3.2 WinIDN WinLDAP | on the machine | X25519, P-256, P-384 |
| client | windows-2025-default-net | .NET 10.0.16 | on the machine | X25519, P-256, P-384 |
| client | macos-15-curl | curl 8.7.1 (x86_64-apple-darwin24.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.64.0 | on the machine | X25519, P-256, P-384, P-521 |
| client | macos-15-urlsession | 15.8.3 | on the machine | X25519, P-256, P-384, P-521 |
| client | macos-26-curl | curl 8.7.1 (x86_64-apple-darwin25.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.68.1 | on the machine | X25519, P-256, P-384, P-521 |
| client | macos-26-urlsession | 26.7.3 | on the machine | X25519MLKEM768, X25519, P-256, P-384, P-521 |
| client | macos-27-curl | curl 8.7.1 (x86_64-apple-darwin26.0) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6 zlib/1.2.12 nghttp2/1.69.0 | on the machine | X25519, P-256, P-384, P-521 |
| client | macos-27-urlsession | 27.0.1 | on the machine | X25519MLKEM768, X25519, P-256, P-384, P-521 |
| server | nginx-1.10-openssl-1.0.2 | nginx version: nginx/1.10.3 (Ubuntu) built with OpenSSL 1.0.2g  1 Mar 2016 | `ubuntu:16.04@sha256:1f1a2d56de1d604801a9671f301190704c25d604a416f59e03c04f5c6ffee0d6` |  |
| server | nginx-openssl-1.1.1 | nginx version: nginx/1.24.0 built with OpenSSL 1.1.1n  15 Mar 2022 (running with OpenSSL 1.1.1w  11 Sep 2023) | `nginx:1.24.0-bullseye@sha256:f6daac2445b0ce70e64d77442ccf62839f3f1b4c24bf6746a857eff014e798c8` |  |
| server | nginx-openssl-3.0 | nginx version: nginx/1.28.0 built with OpenSSL 3.0.15 3 Sep 2024 (running with OpenSSL 3.0.17 1 Jul 2025) | `nginx:1.28.0-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609` |  |
| server | nginx-openssl-3.5 | nginx version: nginx/1.30.9 built with OpenSSL 3.5.7 9 Jun 2026 (running with OpenSSL 3.5.10 1 Dec 2026) | `nginx:1.30.9-trixie@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652` |  |
| server | nginx-only-p384 | nginx version: nginx/1.28.0 built with OpenSSL 3.0.15 3 Sep 2024 (running with OpenSSL 3.0.17 1 Jul 2025) | `nginx:1.28.0-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609` |  |
| server | nginx-without-p384 | nginx version: nginx/1.28.0 built with OpenSSL 3.0.15 3 Sep 2024 (running with OpenSSL 3.0.17 1 Jul 2025) | `nginx:1.28.0-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609` |  |
| server | nginx-only-384-bit | nginx version: nginx/1.30.9 built with OpenSSL 3.5.7 9 Jun 2026 (running with OpenSSL 3.5.10 1 Dec 2026) | `nginx:1.30.9-trixie@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652` |  |
| server | httpd-openssl-3.0 | Server version: Apache/2.4.65 (Unix), libssl3 3.0.16-1~deb12u1 | `httpd:2.4.65-bookworm@sha256:fbc12199ccad031d8047e9c789d65aceee2d14f99ba90664cd3a3996867a5582` |  |
| server | httpd-openssl-3.5 | Server version: Apache/2.4.72 (Unix), libssl3 , libssl3t64 3.5.10-1~deb13u1 | `httpd:2.4.72-trixie@sha256:1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc` |  |
| server | haproxy-openssl-3.0 | HAProxy version 2.8.15-a9aef56 2025/04/22 - https://haproxy.org/, Running on OpenSSL version : OpenSSL 3.0.17 1 Jul 2025 | `haproxy:2.8.15-bookworm@sha256:76eaf6ffeebf5ef726281e49dfaa367ffab0f2e381f441ce72f83cbf080f5e1a` |  |
| server | haproxy-openssl-3.5 | HAProxy version 3.4.11-d76dac1 2026/12/23 - https://haproxy.org/, Running on SSL library version : OpenSSL 3.5.10 1 Dec 2026 | `haproxy:3.4.11-trixie@sha256:6dc3d03965d4288ff2633b36459c9f2cc45cf4cebe6bced46cf21d9ea02311ba` |  |
| server | go-1.23.12 | go1.23.12 | `golang:1.23.12-alpine@sha256:383395b794dffa5b53012a212365d40c8e37109a626ca30d6151c8348d380b5f` |  |
| server | go-1.26.11 | go1.26.11 | `golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab` |  |
| server | go-1.26.12 | go1.26.12 | `golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe` |  |
| server | go-1.27.5 | go1.27.5 | `golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa` |  |
| server | java-17 | Java 17.0.21.1, Eclipse Adoptium | `eclipse-temurin:17.0.21.1_2-jre-noble@sha256:f6a19c1962bad247c71c7a265ea3bd4798a09791fd09b5b43ef91cca6c70902e` |  |
| server | java-21 | Java 21.0.13.1, Eclipse Adoptium | `eclipse-temurin:21.0.13.1_2-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7` |  |
| server | java-25.0.5 | Java 25.0.5.1, Eclipse Adoptium | `eclipse-temurin:25.0.5.1_2-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb` |  |
| server | node-18 | Node.js v18.20.8, OpenSSL 3.0.16 | `node:18.20.8-bookworm-slim@sha256:f9ab18e354e6855ae56ef2b290dd225c1e51a564f87584b9bd21dd651838830e` |  |
| server | node-24 | Node.js v24.24.0, OpenSSL 3.5.10 | `node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202` |  |
| server | gnutls-3.7 | gnutls-serv 3.7.9 | `debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c` |  |
| server | gnutls-3.8.9 | gnutls-serv 3.8.9 | `debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979` |  |
| server | windows-2022-net | .NET 10.0.16 | on the machine |  |
| server | windows-2022-http-sys | Microsoft Windows [Version 10.0.20348.6019] | on the machine |  |
| server | windows-2022-default-net | .NET 10.0.16 | on the machine |  |
| server | windows-2022-default-http-sys | Microsoft Windows [Version 10.0.20348.6019] | on the machine |  |
| server | windows-2025-net | .NET 10.0.16 | on the machine |  |
| server | windows-2025-http-sys | Microsoft Windows [Version 10.0.26100.34034] | on the machine |  |
| server | windows-2025-default-net | .NET 10.0.16 | on the machine |  |
| server | windows-2025-default-http-sys | Microsoft Windows [Version 10.0.26100.34034] | on the machine |  |

<details><summary>Every case</summary>

```
client/openssl-1.0.2/client/A                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.0.2/client/B                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.0.2/client/C                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.0.2/client/D                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.0.2/server/A                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.0.2/server/B                        no key share | 283 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-1.0.2/server/C                        no key share | 283 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-1.0.2/server/D                        no key share | 283 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/openssl-1.1.1/client/A                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1/client/B                        X25519 | 301 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/openssl-1.1.1/client/C                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1/client/D                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1/server/A                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1/server/B                        X25519 | 301 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/openssl-1.1.1/server/C                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1/server/D                        X25519 | 301 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-1.1.1-tls1.2/client/A                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/client/B                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/client/C                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/client/D                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/server/A                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/server/B                 no key share | 206 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/server/C                 no key share | 206 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-1.1.1-tls1.2/server/D                 no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0/client/A                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0/client/B                          X25519 | 315 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/openssl-3.0/client/C                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0/client/D                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0/server/A                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0/server/B                          X25519 | 315 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/openssl-3.0/server/C                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0/server/D                          X25519 | 315 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.0-tls1.2/client/A                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/client/B                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/client/C                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/client/D                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/server/A                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/server/B                   no key share | 206 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/server/C                   no key share | 206 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-3.0-tls1.2/server/D                   no key share | 206 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5/client/A                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/client/B                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/client/C                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/client/D                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/server/A                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/server/B                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/server/C                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5/server/D                          X25519MLKEM768 + X25519 | 1551 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.5-tls1.2/client/A                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/client/B                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/client/C                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/client/D                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/server/A                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/server/B                   no key share | 209 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/server/C                   no key share | 209 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/openssl-3.5-tls1.2/server/D                   no key share | 209 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/curl-debian-11/client/A                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-11/client/B                       X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/curl-debian-11/client/C                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-11/client/D                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-11/server/A                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-11/server/B                       X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/curl-debian-11/server/C                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-11/server/D                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/client/A                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/client/B                       X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/curl-debian-12/client/C                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/client/D                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/server/A                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/server/B                       X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/curl-debian-12/server/C                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-12/server/D                       X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-debian-13/client/A                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/client/B                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/client/C                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/client/D                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/server/A                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/server/B                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/server/C                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-debian-13/server/D                       X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/client/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/client/B                    X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/curl-ubuntu-20.04/client/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/client/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/server/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/server/B                    X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/curl-ubuntu-20.04/server/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-20.04/server/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/client/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/client/B                    X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/curl-ubuntu-22.04/client/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/client/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/server/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/server/B                    X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/curl-ubuntu-22.04/server/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-22.04/server/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/client/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/client/B                    X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/curl-ubuntu-24.04/client/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/client/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/server/A                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/server/B                    X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/curl-ubuntu-24.04/server/C                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-24.04/server/D                    X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/client/A                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/client/B                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/client/C                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/client/D                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/server/A                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/server/B                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/server/C                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/curl-ubuntu-26.04/server/D                    X25519MLKEM768 + X25519 | 1569 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/gnutls-3.7/client/A                           P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.7/client/B                           P-256 + X25519 | 391 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.7/client/C                           P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.7/client/D                           P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.7/server/A                           P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.7/server/B                           P-256 + X25519 | 391 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.7/server/C                           P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.7/server/D                           P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.7-tls1.2/client/A                    no key share | 220 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/client/B                    no key share | 220 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/client/C                    no key share | 220 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/client/D                    no key share | 220 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/server/A                    no key share | 220 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/server/B                    no key share | 220 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/server/C                    no key share | 220 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/gnutls-3.7-tls1.2/server/D                    no key share | 220 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/gnutls-3.8.9/client/A                         P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8.9/client/B                         P-256 + X25519 | 391 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.8.9/client/C                         P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8.9/client/D                         P-256 + X25519 | 391 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8.9/server/A                         P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.8.9/server/B                         P-256 + X25519 | 391 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.8.9/server/C                         P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.8.9/server/D                         P-256 + X25519 | 391 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/client/A              P-256 + X25519 | 393 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/client/B              P-256 + X25519 | 393 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.8-ubuntu-26.04/client/C              P-256 + X25519 | 393 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/client/D              P-256 + X25519 | 393 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/server/A              P-256 + X25519 | 393 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/server/B              P-256 + X25519 | 393 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/gnutls-3.8-ubuntu-26.04/server/C              P-256 + X25519 | 393 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/gnutls-3.8-ubuntu-26.04/server/D              P-256 + X25519 | 393 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/nss/client/A                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/client/B                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/client/C                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/client/D                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/server/A                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/server/B                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/server/C                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/nss/server/D                                  X25519 | 517 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/boringssl-android-14/client/A                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/boringssl-android-14/client/B                 X25519 | 234 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/boringssl-android-14/client/C                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/boringssl-android-14/client/D                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/boringssl-android-14/server/A                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/boringssl-android-14/server/B                 X25519 | 234 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/boringssl-android-14/server/C                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/boringssl-android-14/server/D                 X25519 | 234 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/client/A                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/client/B                          X25519 | 450 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/mbedtls-3.6/client/C                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/client/D                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/server/A                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/server/B                          X25519 | 450 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/mbedtls-3.6/server/C                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/mbedtls-3.6/server/D                          X25519 | 450 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/wolfssl/client/A                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/client/B                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/client/C                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/client/D                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/server/A                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/server/B                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/server/C                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/wolfssl/server/D                              X25519MLKEM768 | 1416 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/share-p384/client/A                           P-384 | 386 bytes | TLS 1.3 X25519 | retry for X25519 | 2 round trips | complete
client/share-p384/client/B                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-p384/client/C                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-p384/client/D                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-p384/server/A                           P-384 | 386 bytes | TLS 1.3 X25519 | retry for X25519 | 2 round trips | complete
client/share-p384/server/B                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-p384/server/C                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-p384/server/D                           P-384 | 386 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/share-mlkem1024/client/A                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/client/B                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/client/C                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/client/D                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 SecP384r1MLKEM1024 | no retry | 1 round trips | complete
client/share-mlkem1024/server/A                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/server/B                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/server/C                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/share-mlkem1024/server/D                      SecP384r1MLKEM1024 | 1944 bytes | TLS 1.3 SecP384r1MLKEM1024 | no retry | 1 round trips | complete
client/shares-firefox-164/client/A                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/client/B                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/client/C                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/client/D                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/server/A                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/server/B                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/server/C                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/shares-firefox-164/server/D                   X25519MLKEM768 + P-384 + X25519 | 1646 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/tls1.2-p384-first/client/A                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/client/B                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/client/C                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/client/D                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/server/A                    no key share | 205 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/tls1.2-p384-first/server/B                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/server/C                    no key share | 205 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p384-first/server/D                    no key share | 205 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/tls1.2-p521-first/client/A                    no key share | 207 bytes | TLS 1.2 P-521 | no retry | 2 round trips | complete
client/tls1.2-p521-first/client/B                    no key share | 207 bytes | TLS 1.2 P-521 | no retry | 2 round trips | complete
client/tls1.2-p521-first/client/C                    no key share | 207 bytes | TLS 1.2 P-521 | no retry | 2 round trips | complete
client/tls1.2-p521-first/client/D                    no key share | 207 bytes | TLS 1.2 P-521 | no retry | 2 round trips | complete
client/tls1.2-p521-first/server/A                    no key share | 207 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/tls1.2-p521-first/server/B                    no key share | 207 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p521-first/server/C                    no key share | 207 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/tls1.2-p521-first/server/D                    no key share | 207 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.23.12/client/A                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.23.12/client/B                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/go-1.23.12/client/C                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.23.12/client/D                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.23.12/server/A                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.23.12/server/B                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/go-1.23.12/server/C                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.23.12/server/D                           X25519Kyber768Draft00 + X25519 | 1471 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/go-1.24.13/client/A                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/client/B                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/client/C                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/client/D                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/server/A                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/server/B                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/server/C                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.24.13/server/D                           X25519MLKEM768 + X25519 | 1471 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/client/A                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/client/B                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/client/C                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/client/D                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/server/A                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/server/B                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/server/C                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11/server/D                           X25519MLKEM768 + X25519 | 1501 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.11-tls1.2/client/A                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/client/B                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/client/C                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/client/D                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/server/A                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/server/B                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/server/C                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.11-tls1.2/server/D                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.12/client/A                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/client/B                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/client/C                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/client/D                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/server/A                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/server/B                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/server/C                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12/server/D                           X25519MLKEM768 + P-384 | 1566 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.26.12-tls1.2/client/A                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/client/B                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/client/C                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/client/D                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/server/A                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/server/B                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/server/C                    no key share | 225 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/go-1.26.12-tls1.2/server/D                    no key share | 225 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/go-1.27.5/client/A                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/client/B                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/client/C                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/client/D                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/server/A                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/server/B                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/server/C                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5/server/D                            X25519MLKEM768 + P-384 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/client/A                  P-384 | 346 bytes | TLS 1.3 X25519 | retry for X25519 | 2 round trips | complete
client/go-1.27.5-tlsmlkem0/client/B                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/client/C                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/client/D                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/server/A                  P-384 | 346 bytes | TLS 1.3 X25519 | retry for X25519 | 2 round trips | complete
client/go-1.27.5-tlsmlkem0/server/B                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/server/C                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-tlsmlkem0/server/D                  P-384 | 346 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/client/A                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/client/B                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/client/C                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/client/D                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/server/A                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/server/B                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/server/C                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/go-1.27.5-no256ecc/server/D                   X25519MLKEM768 + P-384 | 1568 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-8/client/A                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8/client/B                               P-256 | 358 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-8/client/C                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8/client/D                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8/server/A                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8/server/B                               P-256 | 358 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-8/server/C                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8/server/D                               P-256 | 358 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/java-8-tls1.2/client/A                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-8-tls1.2/client/B                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-8-tls1.2/client/C                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-8-tls1.2/client/D                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-8-tls1.2/server/A                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-8-tls1.2/server/B                        no key share | 239 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/java-8-tls1.2/server/C                        no key share | 239 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/java-8-tls1.2/server/D                        no key share | 239 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/java-11/client/A                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11/client/B                              X25519 | 341 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-11/client/C                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11/client/D                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11/server/A                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11/server/B                              X25519 | 341 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-11/server/C                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11/server/D                              X25519 | 341 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-11-tls1.2/client/A                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-11-tls1.2/client/B                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-11-tls1.2/client/C                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-11-tls1.2/client/D                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-11-tls1.2/server/A                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-11-tls1.2/server/B                       no key share | 253 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/java-11-tls1.2/server/C                       no key share | 253 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/java-11-tls1.2/server/D                       no key share | 253 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/java-17/client/A                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-17/client/B                              X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-17/client/C                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-17/client/D                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-17/server/A                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-17/server/B                              X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-17/server/C                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-17/server/D                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/client/A                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/client/B                              X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-21/client/C                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/client/D                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/server/A                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/server/B                              X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-21/server/C                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-21/server/D                              X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/client/A                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/client/B                          X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-25.0.4/client/C                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/client/D                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/server/A                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/server/B                          X25519 + P-256 | 422 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/java-25.0.4/server/C                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.4/server/D                          X25519 + P-256 | 422 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/java-25.0.5/client/A                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/client/B                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/client/C                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/client/D                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/server/A                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/server/B                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/server/C                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-25.0.5/server/D                          X25519MLKEM768 + X25519 | 1575 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/client/A                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/client/B                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/client/C                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/client/D                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/server/A                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/server/B                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/server/C                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/java-27/server/D                              X25519MLKEM768 + X25519 | 1578 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-18/client/A                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-18/client/B                              X25519 | 367 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/node-18/client/C                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-18/client/D                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-18/server/A                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-18/server/B                              X25519 | 367 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/node-18/server/C                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-18/server/D                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/client/A                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/client/B                              X25519 | 367 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/node-20/client/C                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/client/D                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/server/A                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/server/B                              X25519 | 367 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/node-20/server/C                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-20/server/D                              X25519 | 367 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/node-22/client/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/client/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/client/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/client/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/server/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/server/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/server/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-22/server/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/client/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/client/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/client/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/client/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/server/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/server/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/server/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-24/server/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/client/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/client/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/client/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/client/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/server/A                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/server/B                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/server/C                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/node-26/server/D                              X25519MLKEM768 + X25519 | 1586 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.9/client/A                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.9/client/B                           X25519 | 517 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/python-3.9/client/C                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.9/client/D                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.9/server/A                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.9/server/B                           X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/python-3.9/server/C                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.9/server/D                           X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/python-3.14/client/A                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/client/B                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/client/C                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/client/D                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/server/A                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/server/B                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/server/C                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/python-3.14/server/D                          X25519MLKEM768 + X25519 | 1525 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.4.8/client/A                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.4.8/client/B                        X25519 | 320 bytes | TLS 1.3 X448 | retry for X448 | 2 round trips | complete
client/openssl-3.4.8/client/C                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.4.8/client/D                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.4.8/server/A                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.4.8/server/B                        X25519 | 320 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/openssl-3.4.8/server/C                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.4.8/server/D                        X25519 | 320 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/openssl-3.6.5/client/A                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/client/B                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/client/C                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/client/D                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/server/A                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/server/B                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/server/C                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-3.6.5/server/D                        X25519MLKEM768 + X25519 | 1540 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/client/A                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/client/B                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/client/C                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/client/D                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/server/A                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/server/B                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/server/C                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.0.4/server/D                        X25519MLKEM768 + X25519 | 1548 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/client/A                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/client/B                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/client/C                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/client/D                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/server/A                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/server/B                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/server/C                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/openssl-4.1.1/server/D                        X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/client/A                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/client/B                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/client/C                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/client/D                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/server/A                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/server/B                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/server/C                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/boringssl/server/D                            X25519MLKEM768 + X25519 | 1450 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls-xh/client/A                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/client/B                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/client/C                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/client/D                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/server/A                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/server/B                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/server/C                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls-xh/server/D                            X25519 | 264 bytes | TLS 1.3 X25519MLKEM768 | retry for X25519MLKEM768 | 2 round trips | complete
client/rustls/client/A                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/client/B                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/client/C                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/client/D                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/server/A                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/server/B                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/server/C                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/rustls/server/D                               X25519MLKEM768 + P-384 | 1531 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/client/A                               X25519MLKEM768 + X25519 | 1917 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/client/B                               X25519MLKEM768 + X25519 | 1949 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/client/C                               X25519MLKEM768 + X25519 | 1949 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/client/D                               X25519MLKEM768 + X25519 | 2013 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/server/A                               X25519MLKEM768 + X25519 | 1949 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/server/B                               X25519MLKEM768 + X25519 | 1981 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/server/C                               X25519MLKEM768 + X25519 | 2013 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/chrome/server/D                               X25519MLKEM768 + X25519 | 1949 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/client/A                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/client/B                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/client/C                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/client/D                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/server/A                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/server/B                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/server/C                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox/server/D                              X25519MLKEM768 + X25519 + P-256 | 1887 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/client/A                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/client/B                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/client/C                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/client/D                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/server/A                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/server/B                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/server/C                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/firefox-164/server/D                          X25519MLKEM768 + P-384 + X25519 | 1931 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/windows-2022-curl/client/A                    P-384 | 320 bytes | TLS 1.3 P-256 | retry for P-256 | 2 round trips | complete
client/windows-2022-curl/client/B                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl/client/C                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl/client/D                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl/server/A                    P-384 | 320 bytes | TLS 1.3 P-256 | retry for P-256 | 2 round trips | complete
client/windows-2022-curl/server/B                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl/server/C                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl/server/D                    P-384 | 320 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-curl-tls1.2/client/A             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/client/B             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/client/C             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/client/D             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/server/A             no key share | 158 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/server/B             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/server/C             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-curl-tls1.2/server/D             no key share | 158 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/windows-2022-net/client/A                     P-384 | 305 bytes | TLS 1.3 P-256 | retry for P-256 | 2 round trips | complete
client/windows-2022-net/client/B                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-net/client/C                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-net/client/D                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-net/server/A                     P-384 | 305 bytes | TLS 1.3 P-256 | retry for P-256 | 2 round trips | complete
client/windows-2022-net/server/B                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-net/server/C                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-net/server/D                     P-384 | 305 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2022-default-curl/client/A            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl/client/B            X25519 | 257 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/windows-2022-default-curl/client/C            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl/client/D            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl/server/A            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl/server/B            X25519 | 257 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/windows-2022-default-curl/server/C            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl/server/D            X25519 | 257 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-curl-tls1.2/client/A     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/client/B     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/client/C     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/client/D     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/server/A     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/server/B     no key share | 160 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/server/C     no key share | 160 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2022-default-curl-tls1.2/server/D     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2022-default-net/client/A             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-net/client/B             X25519 | 242 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/windows-2022-default-net/client/C             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-net/client/D             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-net/server/A             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-net/server/B             X25519 | 242 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/windows-2022-default-net/server/C             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2022-default-net/server/D             X25519 | 242 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-curl/client/A                    P-384 + P-256 | 389 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-curl/client/B                    P-384 + P-256 | 389 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-curl/client/C                    P-384 + P-256 | 389 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-curl/client/D                    P-384 + P-256 | 389 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-curl/server/A                    P-384 + P-256 | 389 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-curl/server/B                    P-384 + P-256 | 389 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-curl/server/C                    P-384 + P-256 | 389 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-curl/server/D                    P-384 + P-256 | 389 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-curl-tls1.2/client/A             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/client/B             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/client/C             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/client/D             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/server/A             no key share | 158 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/server/B             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/server/C             no key share | 158 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-curl-tls1.2/server/D             no key share | 158 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
client/windows-2025-net/client/A                     P-384 + P-256 | 374 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-net/client/B                     P-384 + P-256 | 374 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-net/client/C                     P-384 + P-256 | 374 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-net/client/D                     P-384 + P-256 | 374 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-net/server/A                     P-384 + P-256 | 374 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-net/server/B                     P-384 + P-256 | 374 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-net/server/C                     P-384 + P-256 | 374 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-net/server/D                     P-384 + P-256 | 374 bytes | TLS 1.3 P-256 | no retry | 1 round trips | complete
client/windows-2025-default-curl/client/A            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-curl/client/B            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-curl/client/C            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-curl/client/D            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-curl/server/A            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-curl/server/B            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-curl/server/C            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-curl/server/D            X25519 + P-256 + P-384 | 427 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-curl-tls1.2/client/A     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/client/B     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/client/C     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/client/D     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/server/A     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/server/B     no key share | 160 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/server/C     no key share | 160 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/windows-2025-default-curl-tls1.2/server/D     no key share | 160 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/windows-2025-default-net/client/A             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-net/client/B             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-net/client/C             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-net/client/D             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-net/server/A             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/windows-2025-default-net/server/B             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-net/server/C             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
client/windows-2025-default-net/server/D             X25519 + P-256 + P-384 | 412 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/client/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/client/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-15-curl/client/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/client/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/server/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/server/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-15-curl/server/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl/server/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-curl-tls1.2/client/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/client/B                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/client/C                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/client/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/server/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/server/B                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/server/C                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-15-curl-tls1.2/server/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-15-urlsession/client/A                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-urlsession/client/B                  X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-15-urlsession/client/C                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-urlsession/client/D                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-urlsession/server/A                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-urlsession/server/B                  X25519 | 517 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-15-urlsession/server/C                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-15-urlsession/server/D                  X25519 | 517 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/client/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/client/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-26-curl/client/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/client/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/server/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/server/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-26-curl/server/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl/server/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-26-curl-tls1.2/client/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/client/B                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/client/C                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/client/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/server/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/server/B                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/server/C                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-26-curl-tls1.2/server/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-26-urlsession/client/A                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/client/B                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/client/C                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/client/D                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/server/A                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/server/B                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/server/C                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-26-urlsession/server/D                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-curl/client/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl/client/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-27-curl/client/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl/client/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl/server/A                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl/server/B                        X25519 | 319 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
client/macos-27-curl/server/C                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl/server/D                        X25519 | 319 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
client/macos-27-curl-tls1.2/client/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/client/B                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/client/C                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/client/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/server/A                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/server/B                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/server/C                 no key share | 226 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
client/macos-27-curl-tls1.2/server/D                 no key share | 226 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
client/macos-27-urlsession/client/A                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/client/B                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/client/C                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/client/D                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/server/A                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/server/B                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/server/C                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
client/macos-27-urlsession/server/D                  X25519MLKEM768 + X25519 | 1532 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/nginx-1.10-openssl-1.0.2/A                    X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2/B                    X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2/C                    X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2/D                    X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2-tls1.2/A             no key share | 211 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2-tls1.2/B             no key share | 211 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2-tls1.2/C             no key share | 211 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-1.10-openssl-1.0.2-tls1.2/D             no key share | 211 bytes | TLS 1.2 P-256 | no retry | 2 round trips | complete
server/nginx-openssl-1.1.1/A                         X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-openssl-1.1.1/B                         X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-openssl-1.1.1/C                         X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-openssl-1.1.1/D                         X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-openssl-1.1.1-tls1.2/A                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-openssl-1.1.1-tls1.2/B                  no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-1.1.1-tls1.2/C                  no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-1.1.1-tls1.2/D                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-openssl-3.0/A                           X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-openssl-3.0/B                           X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-openssl-3.0/C                           X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-openssl-3.0/D                           X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-openssl-3.0-tls1.2/A                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-openssl-3.0-tls1.2/B                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-3.0-tls1.2/C                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-3.0-tls1.2/D                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-openssl-3.5/A                           X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/nginx-openssl-3.5/B                           X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/nginx-openssl-3.5/C                           X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/nginx-openssl-3.5/D                           X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/nginx-openssl-3.5-tls1.2/A                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-openssl-3.5-tls1.2/B                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-3.5-tls1.2/C                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-openssl-3.5-tls1.2/D                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-only-p384/A                             X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/nginx-only-p384/B                             X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-only-p384/C                             X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-only-p384/D                             X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/nginx-only-p384-tls1.2/A                      no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-p384-tls1.2/B                      no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-p384-tls1.2/C                      no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-p384-tls1.2/D                      no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-without-p384/A                          X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-without-p384/B                          X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-without-p384/C                          X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519 | retry for X25519 | 2 round trips | complete
server/nginx-without-p384/D                          X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/nginx-without-p384-tls1.2/A                   no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-without-p384-tls1.2/B                   no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-without-p384-tls1.2/C                   no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-without-p384-tls1.2/D                   no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/nginx-only-384-bit/A                          X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/nginx-only-384-bit/B                          X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-only-384-bit/C                          X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/nginx-only-384-bit/D                          X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 SecP384r1MLKEM1024 | retry for SecP384r1MLKEM1024 | 2 round trips | complete
server/nginx-only-384-bit-tls1.2/A                   no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-384-bit-tls1.2/B                   no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-384-bit-tls1.2/C                   no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/nginx-only-384-bit-tls1.2/D                   no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/httpd-openssl-3.0/A                           X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/httpd-openssl-3.0/B                           X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/httpd-openssl-3.0/C                           X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/httpd-openssl-3.0/D                           X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/httpd-openssl-3.0-tls1.2/A                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/httpd-openssl-3.0-tls1.2/B                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/httpd-openssl-3.0-tls1.2/C                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/httpd-openssl-3.0-tls1.2/D                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/httpd-openssl-3.5/A                           X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/httpd-openssl-3.5/B                           X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/httpd-openssl-3.5/C                           X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/httpd-openssl-3.5/D                           X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/httpd-openssl-3.5-tls1.2/A                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/httpd-openssl-3.5-tls1.2/B                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/httpd-openssl-3.5-tls1.2/C                    no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/httpd-openssl-3.5-tls1.2/D                    no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.0/A                         X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/haproxy-openssl-3.0/B                         X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/haproxy-openssl-3.0/C                         X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/haproxy-openssl-3.0/D                         X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/haproxy-openssl-3.0-tls1.2/A                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.0-tls1.2/B                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.0-tls1.2/C                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.0-tls1.2/D                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.5/A                         X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/haproxy-openssl-3.5/B                         X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/haproxy-openssl-3.5/C                         X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/haproxy-openssl-3.5/D                         X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/haproxy-openssl-3.5-tls1.2/A                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.5-tls1.2/B                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.5-tls1.2/C                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/haproxy-openssl-3.5-tls1.2/D                  no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.23.12/A                                  X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/go-1.23.12/B                                  X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/go-1.23.12/C                                  X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/go-1.23.12/D                                  X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/go-1.23.12-tls1.2/A                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.23.12-tls1.2/B                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.23.12-tls1.2/C                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.23.12-tls1.2/D                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.26.11/A                                  X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.11/B                                  X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.11/C                                  X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.11/D                                  X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.11-tls1.2/A                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.26.11-tls1.2/B                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.26.11-tls1.2/C                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.26.11-tls1.2/D                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.26.12/A                                  X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.12/B                                  X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.12/C                                  X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.12/D                                  X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.26.12-tls1.2/A                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.26.12-tls1.2/B                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.26.12-tls1.2/C                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.26.12-tls1.2/D                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.27.5/A                                   X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.27.5/B                                   X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.27.5/C                                   X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.27.5/D                                   X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/go-1.27.5-tls1.2/A                            no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/go-1.27.5-tls1.2/B                            no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.27.5-tls1.2/C                            no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/go-1.27.5-tls1.2/D                            no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-17/A                                     X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/java-17/B                                     X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/java-17/C                                     X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/java-17/D                                     X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/java-17-tls1.2/A                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-17-tls1.2/B                              no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-17-tls1.2/C                              no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-17-tls1.2/D                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-21/A                                     X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/java-21/B                                     X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/java-21/C                                     X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/java-21/D                                     X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/java-21-tls1.2/A                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-21-tls1.2/B                              no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-21-tls1.2/C                              no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-21-tls1.2/D                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-25.0.5/A                                 X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/java-25.0.5/B                                 X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/java-25.0.5/C                                 X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/java-25.0.5/D                                 X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/java-25.0.5-tls1.2/A                          no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/java-25.0.5-tls1.2/B                          no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-25.0.5-tls1.2/C                          no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/java-25.0.5-tls1.2/D                          no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-18/A                                     X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/node-18/B                                     X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/node-18/C                                     X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/node-18/D                                     X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/node-18-tls1.2/A                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-18-tls1.2/B                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-18-tls1.2/C                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-18-tls1.2/D                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-24/A                                     X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/node-24/B                                     X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/node-24/C                                     X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/node-24/D                                     X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519MLKEM768 | no retry | 1 round trips | complete
server/node-24-tls1.2/A                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-24-tls1.2/B                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-24-tls1.2/C                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/node-24-tls1.2/D                              no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/gnutls-3.7/A                                  X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/gnutls-3.7/B                                  X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/gnutls-3.7/C                                  X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/gnutls-3.7/D                                  X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/gnutls-3.7-tls1.2/A                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/gnutls-3.7-tls1.2/B                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/gnutls-3.7-tls1.2/C                           no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/gnutls-3.7-tls1.2/D                           no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/gnutls-3.8.9/A                                X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/gnutls-3.8.9/B                                X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/gnutls-3.8.9/C                                X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/gnutls-3.8.9/D                                X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/gnutls-3.8.9-tls1.2/A                         no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/gnutls-3.8.9-tls1.2/B                         no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/gnutls-3.8.9-tls1.2/C                         no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/gnutls-3.8.9-tls1.2/D                         no key share | 211 bytes | TLS 1.2 X25519 | no retry | 2 round trips | complete
server/windows-2022-net/A                            X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2022-net/B                            X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-net/C                            X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-net/D                            X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2022-net-tls1.2/A                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-net-tls1.2/B                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-net-tls1.2/C                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-net-tls1.2/D                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-http-sys/A                       X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2022-http-sys/B                       X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-http-sys/C                       X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-http-sys/D                       X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2022-http-sys-tls1.2/A                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-http-sys-tls1.2/B                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-http-sys-tls1.2/C                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-http-sys-tls1.2/D                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-net/A                    X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2022-default-net/B                    X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-default-net/C                    X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-default-net/D                    X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2022-default-net-tls1.2/A             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-net-tls1.2/B             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-net-tls1.2/C             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-net-tls1.2/D             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-http-sys/A               X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2022-default-http-sys/B               X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-default-http-sys/C               X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2022-default-http-sys/D               X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2022-default-http-sys-tls1.2/A        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-http-sys-tls1.2/B        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-http-sys-tls1.2/C        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2022-default-http-sys-tls1.2/D        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-net/A                            X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2025-net/B                            X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-net/C                            X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-net/D                            X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2025-net-tls1.2/A                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-net-tls1.2/B                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-net-tls1.2/C                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-net-tls1.2/D                     no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-http-sys/A                       X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2025-http-sys/B                       X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-http-sys/C                       X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-http-sys/D                       X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 P-384 | retry for P-384 | 2 round trips | complete
server/windows-2025-http-sys-tls1.2/A                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-http-sys-tls1.2/B                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-http-sys-tls1.2/C                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-http-sys-tls1.2/D                no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-net/A                    X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2025-default-net/B                    X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-default-net/C                    X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-default-net/D                    X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2025-default-net-tls1.2/A             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-net-tls1.2/B             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-net-tls1.2/C             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-net-tls1.2/D             no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-http-sys/A               X25519MLKEM768 + X25519 | 1572 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2025-default-http-sys/B               X25519MLKEM768 + P-384 + X25519 | 1673 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-default-http-sys/C               X25519MLKEM768 + P-384 | 1637 bytes | TLS 1.3 P-384 | no retry | 1 round trips | complete
server/windows-2025-default-http-sys/D               X25519MLKEM768 + X25519 | 1574 bytes | TLS 1.3 X25519 | no retry | 1 round trips | complete
server/windows-2025-default-http-sys-tls1.2/A        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-http-sys-tls1.2/B        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-http-sys-tls1.2/C        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
server/windows-2025-default-http-sys-tls1.2/D        no key share | 211 bytes | TLS 1.2 P-384 | no retry | 2 round trips | complete
```

</details>
