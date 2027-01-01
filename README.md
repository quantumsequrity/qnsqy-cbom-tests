# TLS named groups in Apache Pulsar

This branch builds Apache Pulsar from the head of pull request 28190, which adds the setting `tlsNamedGroups` of PIP-510, and from the main branch of the same day. It starts that broker and that proxy with different values of the setting, for each TLS engine (OpenSSL, the JDK, Conscrypt), and records on the wire which key exchange group each connection agrees on.

- `brokers`: the binary port and the web port, asked by OpenSSL 3.5 and by the Java client and admin client of the same build. Also wrong names, and lists that an engine does not know.
- `proxies`: the same for both ports of the proxy, in front of a broker that accepts only X25519MLKEM768.
- `clients`: the released clients of Java, C++, Python, Node.js, Go, .NET and Rust with their own defaults.
- `own-tests` and `container-test`: the project's own tests for the setting, from pull requests 28190 and 28116.

Every connection is compared with the rule in `trial/cases.py`. The run is red when one is missing or different. The page of the last job, `result`, has the tables.

To run it: push to this branch, or fork the repository and start the workflow there. Commits and versions stand at the top of the workflow. Linux x86_64 only.
