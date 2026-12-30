# SPAKE2 test vectors for P-384, P-521, edwards25519 and edwards448

[RFC 9382](https://www.rfc-editor.org/rfc/rfc9382) has nine ciphersuites in its Table 1, and in appendix B test vectors
for one of them, with P-256 and SHA256. These are vectors for the five on the other curves, in the same form: four for
each, with the names `server` and `client`, with one of them, and without.

| File | What it is |
|---|---|
| `spake2.txt` | 20 vectors in the form of appendix B |
| `spake2.json` | the same as JSON |
| `make.py` | makes both, with Python alone: `python3 make.py make .` |
| `check/` | two more programs that compute them again |

With SHA256 each key has 128 bits, on P-384 too: section 4 takes half of the hash. For keys of 256 bits use P-384 with
SHA512.

## The inputs

`w`, `x` and `y` are 128 bytes of SHAKE256 of a sentence, as a big-endian number, modulo the order. The first one:

    printf %s "RFC 9382, SPAKE2 test vectors, SPAKE2-P384-SHA256-HKDF-HMAC, A='server', B='client', w" | openssl dgst -shake256 -xoflen 128

All secrets here are public. Use them for tests only.

## Three places to look at closely

- `w` in the transcript is big-endian and as long as the order, on edwards25519 (32 bytes) and edwards448 (56) as well.
- `K` includes the cofactor: 8 on edwards25519, 4 on edwards448.
- Section 6 says: "For Ed25519, the compressed encoding is used [RFC8032]; all others use the uncompressed SEC1
  encoding." For edwards448 these vectors use the encoding of RFC 8032, in which the RFC prints its M and N.

## What is checked

- `make.py prove` gives back what is printed already: M and N of all curves from their seeds, appendix B, and the shares
  and shared points of RFC 9383 (SPAKE2+) and RFC 9588 (SPAKE for Kerberos), which use the same M and N.
- A program in Go (crypto/elliptic, filippo.io/edwards25519, CIRCL) computes all 20 vectors, once as A and once as B. One
  with OpenSSL computes the 12 with P-384 and P-521.
- Both refuse a message in which one bit was changed, and the comparison notices a change in each field of the file.
