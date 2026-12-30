# ECVRF suites with P-384 and P-521, in the wording of RFC 9381, Section 5.5

A proposal, not a standard. The names in square brackets are the references of RFC 9381. The test vectors are in [this folder](README.md).

This document defines ECVRF-P384-SHA384-TAI as follows:

* suite_string = TBD1. (Our test vectors use 0x05 as a placeholder.)
* The EC group G is the NIST P-384 elliptic curve, with the finite field and curve parameters as specified in Section 3.2.1.4 of [SP-800-186] and Section 2.7 of [RFC5114]. For this group, fLen = qLen = 48 and cofactor = 1.
* cLen = 24.
* The key pair generation primitive is specified in Section 3.2.1 of [SECG1] (q, B, SK, and Y in this document correspond to n, G, d, and Q in Section 3.2.1 of [SECG1]). In this ciphersuite, the secret scalar x is equal to the secret key SK.
* encode_to_curve_salt = PK_string.
* The ECVRF_nonce_generation function is as specified in Section 5.4.2.1 of [RFC9381].
* The int_to_string function is the I2OSP function specified in Section 4.1 of [RFC8017]. (This is big-endian representation.)
* The string_to_int function is the OS2IP function specified in Section 4.2 of [RFC8017]. (This is big-endian representation.)
* The point_to_string function converts a point on E to an octet string according to the encoding specified in Section 2.3.3 of [SECG1] with point compression on. This implies that ptLen = fLen + 1 = 49.
* The string_to_point function converts an octet string to a point on E according to the encoding specified in Section 2.3.4 of [SECG1]. This function MUST output "INVALID" if the octet string does not decode to a point on the curve E.
* The hash function Hash is SHA-384 as specified in [RFC6234], with hLen = 48.
* The ECVRF_encode_to_curve function is as specified in Section 5.4.1.1 of [RFC9381], with interpret_hash_value_as_a_point(s) = string_to_point(0x02 || s).

This document defines ECVRF-P384-SHA384-SSWU as identical to ECVRF-P384-SHA384-TAI, except that

* suite_string = TBD2. (Our test vectors use 0x06 as a placeholder.)
* The ECVRF_encode_to_curve function is as specified in Section 5.4.1.2 of [RFC9381], with h2c_suite_ID_string = P384_XMD:SHA-384_SSWU_NU_ (the suite is defined in Section 8.3 of [RFC9380]).

This document defines ECVRF-P521-SHA512-SSWU as identical to ECVRF-P384-SHA384-SSWU, except that

* suite_string = TBD3. (Our test vectors use 0x07 as a placeholder.)
* The EC group G is the NIST P-521 elliptic curve, with the finite field and curve parameters as specified in Section 3.2.1.5 of [SP-800-186] and Section 2.8 of [RFC5114]. For this group, fLen = qLen = 66 and cofactor = 1. This implies that ptLen = fLen + 1 = 67.
* cLen = 33.
* The hash function Hash is SHA-512 as specified in [RFC6234], with hLen = 64.
* The ECVRF_encode_to_curve function is as specified in Section 5.4.1.2 of [RFC9381], with h2c_suite_ID_string = P521_XMD:SHA-512_SSWU_NU_ (the suite is defined in Section 8.4 of [RFC9380]).

This document defines no ECVRF-P521-SHA512-TAI. Section 5.4.1.1 of [RFC9381] says: "To use this algorithm, hLen MUST be at least fLen." With SHA-512 and P-521, hLen = 64 and fLen = 66.

## Security levels

The rules are those of Sections 7.2 and 7.3 of [RFC9381]. The strength of a curve is that of Table 1 of [SP-800-186]: 192 bits for P-384 and 256 for P-521.

* cLen is half of qLen, as in the suites of RFC 9381 (16 of 32): 24 of 48 for P-384, and 33 of 66 for P-521. The bits of c are the limit for uniqueness. For P-384, cLen = 16 would keep it at 128. For P-521, cLen = 32 would give 256.
* The hash functions are those of the P-384 and P-521 suites in RFC 9380. The 48 octets of SHA-384 are as many as try and increment needs for P-384 (hLen at least fLen).
* The rules count whole octets. 66 octets hold 528 bits, but the order of P-521 has 521. So "at most 264" below is a result of the rule, and the strength of the curve is less.

| Property | Rule | P-256 | P-384 | P-521 |
|---|---|---|---|---|
| Uniqueness | 8*min(qLen, cLen) | 128 | 192 | 264 |
| Collision resistance | 8*min(qLen/2, hLen/2) | 128 | 192 | 256 |
| Selective pseudorandomness | decisional Diffie-Hellman problem in G, at most 8*qLen/2 | at most 128 | at most 192 | at most 264 |
| Full pseudorandomness, provable, after 2^32 proofs with one key | the line above, minus 32 | at most 96 | at most 160 | at most 232 |
| Encoding to the curve, SSWU | k of the suite in RFC 9380 | 128 | 192 | 256 |

For the last but one line, Section 7.3 of [RFC9381] names three options. One is a stronger group "by specifying a new ciphersuite".

## For the group to decide

1. **suite_string.** RFC 9381 uses 0x01 to 0x04 for the ECVRF and 0x01 to 0x03 for the RSA-FDH-VRF, and has no registry. Section 7.10 asks for a value that differs from these. Every value in our vectors except SK, PK, and alpha depends on suite_string. If the group takes other values than 0x05, 0x06 and 0x07, three constants change in each of our two programs, and one run makes the vectors again.

2. **cLen.**
   * P-384: with 24, a proof has 49 + 24 + 48 = 121 octets. With 16 it has 113, and uniqueness stays at about 128 bits.
   * P-521: with 33, a proof has 67 + 33 + 66 = 166 octets. With 32 it has 165, and uniqueness is at 256 bits by the rule, still the strength of the curve.
   * The key transparency protocol writes the length of a proof and of an output into its suites (draft-ietf-keytrans-protocol-06, Section 11.1). They would be VRF.Np = 121 and VRF.Nh = 48 for P-384, and 166 and 64 for P-521.

3. **Ed448.** Versions 00 and 01 of draft-irtf-cfrg-vrf had a note about such a suite. It needs more than other parameters:
   * Nonce: Section 5.4.2.2 of RFC 9381 takes octets 32 to 63 of Hash(SK). Ed448 (RFC 8032, Section 5.2.6) takes octets 57 to 113 of SHAKE256(SK, 114), and puts dom4(F, C) in front of the input of the second hash.
   * Hash: the output length of SHAKE256 has to be fixed, and with it hLen and the length of beta.
   * Try and increment: in the encoding of a point, the last of the 57 octets holds nothing but the sign bit. So 57 octets of a hash are a point in about 1 of 256 cases, and all 256 values of ctr fail for about 37 percent of the inputs. A rule for the last octet is needed.
   * RFC 9380 has the suite for the other encoding: edwards448_XOF:SHAKE256_ELL2_NU_, Section 8.6.
