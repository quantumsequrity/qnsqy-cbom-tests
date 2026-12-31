# Three default group lists of OpenSSL, measured with real clients and servers

[openssl/openssl#34804](https://github.com/openssl/openssl/pull/34804) moves P-384 ahead of X25519 and P-256 in `TLS_DEFAULT_GROUP_LIST`. This trial compares three lists: **A** master at the base of the pull request, **B** the pull request, **C** the proposal in its review.

1. A server with each list and 60 clients: which group a client gets, and whether it needs a HelloRetryRequest (one more round trip) or fails. Once with the defaults, once with `-serverpref`, for 16 of them also or only with TLS 1.2.
2. A client with each list and 29 servers: the bytes and key shares of its first message, and the group.
3. The work of the server for one key exchange, with two builds on one machine.

A relay on localhost keeps every byte, and OpenSSL prints its own trace. Two readers look at them separately and must agree. The last job wants a result for each of the 624 planned cases and is red when one is missing.

Run it: push to the branch `openssl-groups` or start the workflow by hand; the table then stands in the summary of the run. One part on a machine with Docker: `sh trial/build.sh linux bin && BIN=bin OUT=results python3 trial/measure.py distributions`.

Files in `trial/`: `cases.py` names every client and server with its image, `measure.py` runs them, `hello.py` reads the bytes and the trace, `table.py` makes [RESULT.md](RESULT.md), here with the table of [the run of 31 December 2026](https://github.com/quantumsequrity/qnsqy-cbom-tests/actions/runs/52948993534). All servers run on the same machine as the clients, and the keys are made new in every job and never printed.
