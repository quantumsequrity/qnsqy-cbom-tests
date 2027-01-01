# TLS named groups in Apache Kafka

This branch builds Apache Kafka from the head of pull request 22865, which adds the setting `ssl.named.groups` of KIP-1376, and from trunk of the same day. It starts that broker with a TLS listener for each value of the setting, and records on the wire which key exchange group each connection agrees on.

- `brokers`: on JDK 25, 27, 21 and 17, with the JDK's own TLS provider and with Conscrypt as `ssl.provider`. The listeners are asked by OpenSSL 3.5 and by the Java producer of the same build, with both providers.
- `own-tests`: the project's own test classes for the setting.

Every connection is compared with the rule in `trial/cases.py`. The run is red when one is missing or different. The page of the last job, `result`, has the tables.

To run it: push to this branch, or fork the repository and start the workflow there. Commits and versions stand at the top of the workflow. Linux x86_64 only.
