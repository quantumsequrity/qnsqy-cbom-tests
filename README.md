# ECVRF with P-384 and P-521: three suites and their test vectors

A verifiable random function (VRF) gives an output and a proof that this output is the right one. The elliptic curve suites of [RFC 9381](https://www.rfc-editor.org/rfc/rfc9381) use P-256 and edwards25519, for a security level of about 128 bits. Here are two suites with P-384 and SHA-384, for about 192 bits, and one with P-521 and SHA-512, for about 256 bits, put together by the rules of the same RFC.

They are a proposal, not a standard. The values of suite_string, 0x05, 0x06 and 0x07, are placeholders: RFC 9381 ends at 0x04 and has no registry for more. Every value of a vector except SK, PK and alpha depends on them.

## Parameters

| | P-256, RFC 9381 | P-384, here | P-521, here | Source |
|---|---|---|---|---|
| Names | ECVRF-P256-SHA256-TAI and -SSWU | ECVRF-P384-SHA384-TAI and -SSWU | ECVRF-P521-SHA512-SSWU | RFC 9381, 5.5 |
| suite_string | 0x01 and 0x02 | 0x05 and 0x06, placeholders | 0x07, placeholder | RFC 9381, 5.5 and 7.10 |
| Group, all with cofactor 1 | P-256 | P-384 | P-521 | SP 800-186, 3.2.1.3 to 3.2.1.5; RFC 5114, 2.6 to 2.8 |
| fLen, qLen | 32, 32 | 48, 48 | 66, 66 | octets of p and of q |
| ptLen | 33 | 49 | 67 | fLen + 1: SEC 1, 2.3.3, with compression |
| Hash, hLen | SHA-256, 32 | SHA-384, 48 | SHA-512, 64 | RFC 6234 |
| cLen | 16 | 24 | 33 | half of qLen: RFC 9381, 5 and 7.2 |
| Length of pi | 81 | 121 | 166 | ptLen + cLen + qLen |
| Length of beta | 32 | 48 | 64 | hLen |
| Nonce of RFC 6979 | with SHA-256 | with SHA-384 | with SHA-512, two blocks of HMAC for each k | RFC 9381, 5.4.2.1 |
| TAI: hash value s to point | string_to_point(0x02 \|\| s) | the same | no suite, see below | RFC 9381, 5.4.1.1 and 5.5 |
| SSWU: suite of RFC 9380 | P256_XMD:SHA-256_SSWU_NU_ | P384_XMD:SHA-384_SSWU_NU_ | P521_XMD:SHA-512_SSWU_NU_ | RFC 9380, 8.2 to 8.4 |
| SSWU: k, L, Z | 128, 48, -10 | 192, 72, -12 | 256, 98, -4 | RFC 9380, 8.2 to 8.4 |
| SSWU: DST | "ECVRF_" \|\| suite of RFC 9380 \|\| suite_string | the same | the same | RFC 9381, 5.4.1.2 |

There is no TAI suite with P-521, because RFC 9381, 5.4.1.1, says: "To use this algorithm, hLen MUST be at least fLen." SHA-512 has hLen = 64, and P-521 has fLen = 66.

## Files

| File | What it is |
|---|---|
| [section.md](section.md) | the three suites in the wording of RFC 9381, Section 5.5, their security levels, and what a group has to decide |
| `ecvrf-p384.txt`, `ecvrf-p521.txt` | six vectors for P-384 and three for P-521, in the form of RFC 9381, Appendix B |
| `ecvrf-p384.json`, `ecvrf-p521.json` | the same with all values on the way, and one hash value over 256 more proofs for each suite |
| `make.py` | makes these four files. Python 3, standard library only |
| `verify.go` | computes everything a second time. Go, standard library only |

The two programs were written separately from the text of the RFCs and share no code. They are for test vectors only, not for real keys.

## What is checked

Each program first has to give back published values, for P-256 the whole ECVRF, for P-384 and P-521 each part that has published vectors:

| Published in | What is compared | Checks |
|---|---|---|
| RFC 9381, B.1 and B.2 | the two P-256 suites: every value that is printed there, and the result of verify | 27 + 36 |
| RFC 9380, J.1.2, J.2.2 and J.3.2 | the encoding to P-256, P-384 and P-521: u, Q and P | 25 + 25 + 25 |
| RFC 6979, A.2.5 to A.2.7 | P-256, P-384 and P-521: public key, nonce k, and r, which is the x-coordinate of k*B modulo q | 22 + 22 + 22 |

Then `verify.go` makes the nine proofs again from the secret keys, compares every value, and verifies the proofs. It also makes 256 more proofs for each suite, verifies them, and compares one hash value over all of them. Each program also tries 173 changed proofs and keys. Every one has to be refused at the step of RFC 9381 that is there for it: another alpha, Gamma, c, s or key, s >= q, x >= p, points that are not on the curve or at infinity, wrong lengths, a proof with another suite_string. The summary of a run shows all counts, and the run is red when one case is wrong or missing. The last step tries this: with one value changed, and with one example left out, both programs have to fail.

## Keys

The keys of the nine vectors are published test values. RFC 6979 has one key for P-384 (A.2.6) and one for P-521 (A.2.7), so the vectors with "sample" and "test" share it, as Examples 10 and 11 of RFC 9381 share the P-256 key of A.2.5. The third key of a curve is the value D in NIST's example of ECDSA, for [P-384 with SHA-384](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/P384_SHA384.pdf) (page 1) and for [P-521 with SHA-512](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/P521_SHA512.pdf) (page 2), from [Examples with Intermediate Values](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values). `make.py` compares the public keys on page 2. The message is that of Example 12 of RFC 9381, although its text names the source of the P-256 key. The 256 more proofs follow a rule in the JSON files: for P-384 a hash gives the keys, for P-521 they are the published ones.

## Run it

```sh
mkdir rfc made
for n in 6979 9380 9381; do curl -o rfc/rfc$n.txt https://www.rfc-editor.org/rfc/rfc$n.txt; done
sha256sum -c rfc.sha256
python3 make.py rfc made
go run verify.go rfc ecvrf-p384.json ecvrf-p521.json
```
