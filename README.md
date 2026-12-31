# step-ca: which key does the server show, and which clients can connect?

[Pull request 2890](https://github.com/smallstep/certificates/pull/2890) lets an operator choose the key of step-ca's own HTTPS certificate, with `tls.serverKey` in `ca.json`. Until now that key is always P-256. This trial builds the pull request at commit 5622b2e, starts it next to the released step-ca 0.31.0, and asks both with the client of OpenSSL 3.5.10. Everything runs in one container without a network.

What must come out: 31 lines "ok" and at the end `planned 31, measured 31, as expected 31`. One line "BAD", or one that is missing, makes the run red.

1. **What `step ca init` makes:** P-384 keys for the root, the intermediate and SSH, a P-256 key for the first provisioner, and in `ca.json` two cipher suites for TLS 1.2, both for ECDSA keys.
2. **step-ca 0.31.0:** a client that accepts only P-384 signatures is refused, with and without the new option in `ca.json`. This is the control.
3. **The pull request:** the same client connects when the server key is P-384. P-384, P-521 and Ed25519 keys work with TLS 1.2. An RSA key works with TLS 1.3 and refuses TLS 1.2, until a cipher suite for RSA is added.
4. **The first provisioner, replaced by one with a P-384 key** (step-ca 0.31.0): the commands, and what then happens to a token and to a certificate of the old one.

To repeat it on any machine with Docker: `docker build -t trial . && docker run --rm --network none trial`

`Dockerfile` names the versions, `trial.sh` is the trial. The authority, its keys and its password are made new inside the container, are never printed and vanish with it.
