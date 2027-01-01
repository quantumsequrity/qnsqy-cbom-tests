# Sparkle with ML-DSA: do its own tools agree with OpenSSL and Go on macOS?

[Pull request 3000](https://github.com/sparkle-project/Sparkle/pull/3000) of Sparkle, the updater inside many macOS apps, adds ML-DSA-87 signatures beside EdDSA. This trial builds the branch at [24231d0](https://github.com/sparkle-project/Sparkle/tree/24231d08859c92e5c1b8f1e1ad7335b2cdb23ee0) with the command of the project's own workflow, changes nothing in it, and runs its real `generate_keys`, `sign_update`, `generate_appcast` and `sparkle` on macOS 15 (Apple silicon and Intel), macOS 26 and macOS 27.

- S: signatures and keys in both directions, against OpenSSL 3.5 and Go 1.27.5, one changed byte refused on every side, and the ML-DSA-87 tests of Wycheproof through the project's verifier.
- V: an update with the old signature, the new one or both, for an app with the old key, the new key or both keys, through `SUSignatureVerifier`.
- A: `generate_appcast` with three archives, separate and inline signatures, a signed feed, a missing and a wrong key, and what `--dump` prints.
- U: real updates of small throw-away apps from a server on 127.0.0.1, also with the updater of release 2.11.2, and apps that switch off a check that ML-DSA needs.
- K: private key files in the forms that OpenSSL 3.5 writes, read by all three tools, with the exact message.
- M: a key made by release 2.11.2, taken over by the new `generate_keys`.
- The unit tests and UI tests of the branch, counted, on macOS 26 and on macOS 15 (Intel).

`trial.py` holds the plan: each case and its expected result stand in the file before anything runs. The log has one line for each case and ends with `SUMMARY planned=N measured=N differ=N`; the job is red if a case differs or is missing. The keys are made inside the job, are never printed and are gone with it. The only fixed seed is the public one of the project's [unit test](https://github.com/sparkle-project/Sparkle/blob/24231d08859c92e5c1b8f1e1ad7335b2cdb23ee0/Tests/SUSignatureVerifierTest.m#L34).

To run it: push the branch, or read the steps in `.github/workflows/sparkle-mldsa.yml` and set the variables named at the top of `trial.py`.
