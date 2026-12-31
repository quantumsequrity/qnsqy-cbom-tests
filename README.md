# zot: which TLS key exchange group does each client get?

[Pull request 4912](https://github.com/project-zot/zot/pull/4912) adds hybrid post-quantum groups to the list that zot gives to Go's TLS server. In the review a maintainer proposed a smaller change: take the list away and leave the choice to Go. This trial builds both, and measures what common clients get, without FIPS mode, with `GODEBUG=fips140=on` and with `GODEBUG=fips140=only`.

A small relay stands between client and zot and reads the start of the handshake, which is in clear text: the groups that the client offers, the one that zot takes, and whether zot had to ask for a second ClientHello (one more round trip).

What must come out: 86 lines "ok" and at the end `planned 86, measured 86, as expected 86`. One line "BAD", or one that is missing, makes the run red. The table at the top of `zot-groups.py` says what is expected of each client.

- **Clients:** crane 0.22.1, oras 1.5.0, docker 29.10.2, containerd 2.4.4, skopeo 1.25.1 and zot 2.1.24 (sync on demand), each by digest. curl, podman and a second docker are those of GitHub's Ubuntu 26.04 machine, the log names their versions. Ubuntu builds podman with the setting `tlsmlkem=0`, so podman is tried once more with `GODEBUG=tlsmlkem=1`.
- **Controls:** a client that offers only X25519MLKEM768 is refused by zot as it was before the pull request, and by the list in FIPS mode. A client that offers only X25519 is refused in FIPS mode by both. curl names the group in its own words, and they must agree with the relay.

Files: `zot-groups.py` is the trial, `smaller.patch` is the maintainer's change [word for word](https://github.com/project-zot/zot/pull/4912#issuecomment-8237070135), `.github/workflows/zot-groups.yml` builds and downloads everything and starts it. The certificate is made new in each run.
