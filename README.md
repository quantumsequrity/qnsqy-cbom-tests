# HPKE test vectors for P-384

`test-vectors.json` of [hpkewg/hpke](https://github.com/hpkewg/hpke) has vectors for four KEMs. RFC 9180 and
draft-ietf-hpke-hpke define a fifth, DHKEM(P-384, HKDF-SHA384), KEM 0x0011, and it has none
([issue 104](https://github.com/hpkewg/hpke/issues/104)). These are vectors for it, in the same form.

| File | What it is |
|---|---|
| `p384.json` | 16 vectors: HKDF-SHA256 and HKDF-SHA512, four AEADs, base and psk mode, as the other KEMs have them |
| `p384-sha384.json` | 8 vectors with HKDF-SHA384 |
| `p384.patch` | puts the 16 into the working group's file (commit 8668538c), between P-256 and P-521: `git apply p384.patch` |
| `make.py` | makes all of this |
| `check/` | five programs that compute the vectors again |

`info`, `psk`, `psk_id`, the plaintext, the 257 messages and the three exports are those of the other vectors.

## The seeds

`ikmR` and `ikmE` are the SHA-384 of a sentence, and nothing else goes in. The first one:

    printf %s 'hpkewg/hpke issue 104, P-384 test vectors, mode=0, kem_id=17, kdf_id=1, aead_id=1, ikmR' | sha384sum

All keys here are public. Use them for tests only.

## Make them again

    pip install cryptography
    python3 make.py prove test-vectors.json    # the working group's file: do its 64 vectors come back from their seeds?
    python3 make.py make .

## What is checked

`check/run.sh` builds five programs: crypto/hpke of Go, CIRCL, OpenSSL, the working group's reference code
(hpkewg/hpke-pq), and BoringSSL's own test. They start from the seeds and compute every value they can show, open every
ciphertext with the recipient's key, and get a changed byte in `enc`, in `pkRm` and in a ciphertext.
`check/compare.py` knows how many comparisons there have to be, and fails when one is missing or different.
Then one field of the file after the other is changed, and the check has to notice each change.
