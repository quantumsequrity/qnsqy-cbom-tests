# Apache Tomcat: what the post-quantum key exchange and an ML-DSA certificate need

A trial for the section [Post Quantum Cryptography](https://tomcat.apache.org/tomcat-11.0-doc/ssl-howto.html#Post_Quantum_Cryptography) of Tomcat's page on TLS. It uses the official images by digest:

| Role | Image | Java |
|---|---|---|
| new | tomcat:11.0.30-jre25-temurin-resolute | 25.0.5.1 |
| control 1 | tomcat:11.0.30-jre21-temurin-resolute | 21.0.13.1 |
| control 2 | tomcat:11.0.26-jre25-temurin-resolute | 25.0.4.1 |

What must come out: 27 lines "CASE ok", no "CASE BAD", and at the end `SUMMARY planned=27 measured=27 bad=0`. The job is red if one line differs or is missing.

1. JSSE (Java's own TLS), one RSA certificate, nothing set: a client gets X25519MLKEM768, also one that offers only that. The same with an EC certificate.
2. The same configuration with the two older Java versions: X25519, and a client that offers only X25519MLKEM768 is refused.
3. `groups="x25519,secp256r1"`: that client is refused with the new Java too. With X25519MLKEM768 in the list it gets it.
4. The RSA and the MLDSA certificate of the page with JSSE: Tomcat starts without a warning. OpenSSL and curl with their defaults, and the curl command of the page, fail (exit code 35). A client without ML-DSA, or with ML-DSA at the end of its list, gets the RSA certificate. The reason is only in the log of the handshake logger.
5. The same two certificates with OpenSSL (Tomcat Native, which is inside the image): Tomcat starts without an error in its log, all clients connect, and the curl command of the page shows X25519MLKEM768 and id-ml-dsa-65.

The keys are made new inside the job, live two days at most and are never printed. The servers have no network.

Files: `tomcat-pqc.sh` is the trial (docker or podman), `.github/workflows/tomcat-pqc.yml` starts it.
