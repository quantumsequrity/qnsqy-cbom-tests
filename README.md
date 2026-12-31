# MLKEM1024-P384 from `@noble/post-quantum` against the test vector of the HPKE draft

[SkySend issue 188](https://github.com/Skyfay/SkySend/issues/188) plans a new suite for file requests with MLKEM1024-P384 (KEM 0x0051) of [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/05/). The library that SkySend already uses, `@noble/post-quantum` 0.8.0, has this KEM under the name `ml_kem1024_p384`. This trial looks whether it gives the values of the draft in the places where the web app and the command line client run.

It takes the [test vector of draft 05](https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json#L532) (HKDF-SHA384 and AES-256-GCM). The KEM comes from the library, the key schedule and AES-GCM come from Web Crypto. The same 15 cases run in Chromium, Firefox and WebKit (the image of Playwright 1.66.1), in Node.js 24 and in Bun 1.4.3:

- key pair, `enc`, shared secret, key, nonce, exporter secret, ten messages and five exported values: as in the draft
- `enc` with one changed bit, once for each of its 1,665 bytes, and `enc` with the P-384 point negated: refused
- a new random key: the lengths of all parts
- a control that must not fit: the older `QSF_ml_kem1024_p384` of the same package
- what Web Crypto has without the library: P-384, ML-KEM-1024, SHA3-256

The output names the version of each browser and ends with `planned 75, measured 75, as expected 75`. The job is red if a case is missing or different.

To repeat it: `bash skysend-kem.sh`. It needs docker (or `ENGINE=podman`) and loads about 1.2 GB of images. Every image, package and file is fixed by its digest.

Not tried: SkySend itself, its mobile app, Safari on an Apple device (WebKit is the build of Playwright for Linux).
