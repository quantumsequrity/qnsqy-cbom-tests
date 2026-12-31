# zot: which TLS key exchange group does each client get?

[Pull request 4930](https://github.com/project-zot/zot/pull/4930) takes the list of groups out of zot and leaves the choice to Go. [Pull request 4912](https://github.com/project-zot/zot/pull/4912) keeps a list and adds hybrid post-quantum groups to it. This trial builds both and measures what common clients get, without FIPS mode, with `GODEBUG=fips140=on` and with `GODEBUG=fips140=only`.

**Job "clients"** (`zot-groups.py`): a small relay stands between client and zot and reads the start of the handshake, which is in clear text: the groups that the client offers, the one that zot takes, and whether zot had to ask for a second ClientHello (one more round trip). The clients are crane 0.22.1, oras 1.5.0, docker 29.10.2, containerd 2.4.4, skopeo 1.25.1 and zot 2.1.24 (sync on demand), each by digest, and curl, podman and docker as they stand on GitHub's Ubuntu 26.04 machine. Ubuntu builds podman with the setting `tlsmlkem=0`, so podman is tried once more with `GODEBUG=tlsmlkem=1`. Controls: a client that offers only X25519MLKEM768 is refused by main, and by 4912 in FIPS mode. A client that offers only X25519 is refused in FIPS mode by both. curl names the group in its own words, and they must agree with the relay.

**Job "suite"** (`suite.sh`): the test suite that pull request 4930 brings, `test/blackbox/fips140_tls.bats`, not changed. Three of its 21 tests skip themselves when OpenSSL knows no hybrid groups. So it runs on Ubuntu 24.04 (OpenSSL 3.0) and on Ubuntu 26.04 (OpenSSL 3.5). The same suite against main is the control and has to fail.

What must come out: `planned 86, measured 86, as expected 86` and twice `planned 42, measured 42, as expected 42`. One line "BAD", or one that is missing, makes the run red.

`build.sh` builds zot without its extensions, like `make binary-minimal`. The certificates are made new in each run.
