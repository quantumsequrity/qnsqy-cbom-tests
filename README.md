# ECVRF with P-384: two suites and their test vectors

A verifiable random function (VRF) gives an output and a proof that this output is the right one. The elliptic curve suites of [RFC 9381](https://www.rfc-editor.org/rfc/rfc9381) use P-256 and edwards25519, for a security level of about 128 bits. Here are two suites with P-384 and SHA-384, for about 192 bits, put together by the rules of the same RFC.

They are a proposal, not a standard. The values of suite_string, 0x05 and 0x06, are placeholders: RFC 9381 ends at 0x04 and has no registry for more. Every value of a vector except SK, PK and alpha depends on them.

## Parameters

| | P-256, RFC 9381 | P-384, here | Source for P-384 |
|---|---|---|---|
| Names | ECVRF-P256-SHA256-TAI and -SSWU | ECVRF-P384-SHA384-TAI and -SSWU | RFC 9381, 5.5 |
| suite_string | 0x01 and 0x02 | 0x05 and 0x06, placeholders | RFC 9381, 5.5 and 7.10 |
| Group | P-256, cofactor 1 | P-384, cofactor 1 | SP 800-186, 3.2.1.4; RFC 5114, 2.7 |
| fLen, qLen | 32, 32 | 48, 48 | octets of p and of q |
| ptLen | 33 | 49 | fLen + 1: SEC 1, 2.3.3, with compression |
| Hash, hLen | SHA-256, 32 | SHA-384, 48 | RFC 6234 |
| cLen | 16 | 24 | half of qLen: RFC 9381, 5 and 7.2 |
| Length of pi | 81 | 121 | ptLen + cLen + qLen |
| Length of beta | 32 | 48 | hLen |
| Nonce | RFC 6979 with SHA-256 | RFC 6979 with SHA-384 | RFC 9381, 5.4.2.1 |
| TAI: hash value s to point | string_to_point(0x02 \|\| s) | the same, s has 48 octets | RFC 9381, 5.4.1.1 and 5.5 |
| SSWU: suite of RFC 9380 | P256_XMD:SHA-256_SSWU_NU_ | P384_XMD:SHA-384_SSWU_NU_ | RFC 9380, 8.3 |
| SSWU: k, L, Z | 128, 48, -10 | 192, 72, -12 | RFC 9380, 8.3 |
| SSWU: DST | "ECVRF_P256_XMD:SHA-256_SSWU_NU_" \|\| 0x02 | "ECVRF_P384_XMD:SHA-384_SSWU_NU_" \|\| 0x06 | RFC 9381, 5.4.1.2 |

## Files

| File | What it is |
|---|---|
| `ecvrf-p384.txt` | six vectors in the form of RFC 9381, Appendix B |
| `ecvrf-p384.json` | the same with all values on the way, and one hash value over 256 more proofs for each suite |
| `make.py` | makes both files. Python 3, standard library only |
| `verify.go` | computes everything a second time. Go, standard library only |

The two programs were written separately from the text of the RFCs and share no code. They are for test vectors only, not for real keys.

## What is checked

Each program first has to give back published values, for P-256 the whole ECVRF, for P-384 each part that has published vectors:

| Published in | What is compared | Checks |
|---|---|---|
| RFC 9381, B.1 and B.2 | the two P-256 suites: every value that is printed there, and the result of verify | 27 + 36 |
| RFC 9380, J.1.2 and J.2.2 | the encoding to P-256 and to P-384: u, Q and P | 25 + 25 |
| RFC 6979, A.2.5 and A.2.6 | P-256 and P-384: public key, nonce k, and r, which is the x-coordinate of k*B modulo q | 22 + 22 |

Then `verify.go` makes the six proofs again from the secret keys, compares every value, and verifies the proofs. It also makes 256 more proofs for each suite, verifies them, and compares one hash value over all of them. Each program also tries 110 changed proofs and keys. Every one has to be refused at the step of RFC 9381 that is there for it: another alpha, Gamma, c, s or key, s >= q, points that are not on the curve or at infinity, wrong lengths, the proof of the other suite. The summary of a run shows all counts, and the run is red when one case is wrong or missing. The last step tries this: with one value changed, and with one example left out, both programs have to fail.

## Keys

The keys of the six vectors are published test values, and those of the 256 more proofs follow from a rule in the JSON file. RFC 6979, A.2.6, has one key for P-384, so the vectors with "sample" and "test" share it, as Examples 10 and 11 of RFC 9381 share the P-256 key of A.2.5. The third key is the value D in NIST's [example of ECDSA with P-384 and SHA-384](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/P384_SHA384.pdf), page 1 (the public key is on page 2, and `make.py` compares it), from [Examples with Intermediate Values](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values). Its message is that of Example 12 of RFC 9381, although the text of the message names the source of the P-256 key.

## Run it

```sh
mkdir rfc made
for n in 6979 9380 9381; do curl -o rfc/rfc$n.txt https://www.rfc-editor.org/rfc/rfc$n.txt; done
sha256sum -c rfc.sha256
python3 make.py rfc made
go run verify.go rfc ecvrf-p384.json
```
