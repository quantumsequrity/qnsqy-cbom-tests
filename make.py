#!/usr/bin/env python3
"""ECVRF (RFC 9381) with P-384 and P-521: test vectors for ECVRF-P384-SHA384-TAI, ECVRF-P384-SHA384-SSWU and
ECVRF-P521-SHA512-SSWU.

  python3 make.py RFC_FOLDER OUT_FOLDER

RFC_FOLDER holds rfc6979.txt, rfc9380.txt and rfc9381.txt. The same code first has to give back what these three
print for P-256, P-384 and P-521. Only then it writes ecvrf-p384 and ecvrf-p521, each as .json and .txt, into OUT_FOLDER.

Names of functions are those of RFC 9381, numbers in brackets are sections. Every key here is a public test value.
Not for real keys: nothing here runs in constant time.
"""
import hashlib
import hmac
import json
import re
import sys
import textwrap
from pathlib import Path

INVALID = "INVALID"


def i2osp(n, length):
    return n.to_bytes(length, "big")


def os2ip(octets):
    return int.from_bytes(octets, "big")


class Curve:
    """y^2 = x^3 - 3x + b over the integers mod p, group order q, cofactor 1. A point is (x, y), infinity is None."""

    def __init__(self, name, p, b, q, gx, gy):
        self.name, self.p, self.b, self.q, self.B = name, p, b, q, (gx, gy)
        self.f_len = (p.bit_length() + 7) // 8
        self.q_len = (q.bit_length() + 7) // 8
        self.pt_len = self.f_len + 1

    def g(self, x):
        return (x * x * x - 3 * x + self.b) % self.p

    def is_square(self, v):
        return pow(v, (self.p - 1) // 2, self.p) in (0, 1)

    def sqrt(self, v):
        return pow(v, (self.p + 1) // 4, self.p)  # p = 3 mod 4 for all three curves

    def add(self, P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        (x1, y1), (x2, y2), p = P, Q, self.p
        if x1 != x2:
            m = (y2 - y1) * pow(x2 - x1, -1, p)
        elif (y1 + y2) % p:
            m = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p)
        else:
            return None
        x3 = (m * m - x1 - x2) % p
        return x3, (m * (x1 - x3) - y1) % p

    def mul(self, n, P):
        R = None
        for bit in bin(n % self.q)[2:]:
            R = self.add(R, R)
            if bit == "1":
                R = self.add(R, P)
        return R

    def sub(self, P, Q):
        return self.add(P, None if Q is None else (Q[0], -Q[1] % self.p))

    def point_to_string(self, P):
        """SEC 1, 2.3.3, with compression."""
        return b"\0" if P is None else bytes([2 + P[1] % 2]) + i2osp(P[0], self.f_len)

    def string_to_point(self, s):
        """SEC 1, 2.3.4, the compressed form and the one octet 0x00 for infinity."""
        if s == b"\0":
            return None
        if len(s) != self.pt_len or s[0] not in (2, 3):
            return INVALID
        x = os2ip(s[1:])
        if x >= self.p or not self.is_square(self.g(x)):
            return INVALID
        y = self.sqrt(self.g(x))
        return x, y if y % 2 == s[0] % 2 else -y % self.p


P256 = Curve(
    "P-256",
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)
P384 = Curve(
    "P-384",
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
    0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
)
P521 = Curve(
    "P-521",
    2**521 - 1,
    0x51953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    0x1FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    0xC6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
    0x11839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
)


# --- RFC 6979, 3.2 -----------------------------------------------------------------------------------------------

def nonce_rfc6979(q, hash_name, x, m):
    """Steps a to h. The check of r in step h.3 is left out, as RFC 9381, 5.4.2.1, wants it."""
    q_bits = q.bit_length()

    def mac(key, data):
        return hmac.digest(key, data, hash_name)

    def bits2int(b):
        return os2ip(b) >> max(0, 8 * len(b) - q_bits)

    def int2octets(v):
        return i2osp(v, (q_bits + 7) // 8)

    h1 = hashlib.new(hash_name, m).digest()  # a
    secret = int2octets(x) + int2octets(bits2int(h1) % q)  # int2octets(x) || bits2octets(h1)
    V = b"\1" * len(h1)  # b
    K = b"\0" * len(h1)  # c
    K = mac(K, V + b"\0" + secret)  # d
    V = mac(K, V)  # e
    K = mac(K, V + b"\1" + secret)  # f
    V = mac(K, V)  # g
    while True:  # h
        T = b""
        while 8 * len(T) < q_bits:
            V = mac(K, V)
            T += V
        k = bits2int(T)
        if 1 <= k < q:
            return k
        K = mac(K, V + b"\0")
        V = mac(K, V)


# --- RFC 9380: encode_to_curve for the suites with SSWU and NU of P-256, P-384 and P-521 ---------------------------

class HashToCurve:
    def __init__(self, suite_id, curve, hash_name, k, Z):
        self.suite_id, self.curve, self.hash_name, self.Z = suite_id, curve, hash_name, Z
        self.L = (curve.p.bit_length() + k + 7) // 8  # [5]

    def expand_message_xmd(self, msg, dst, length):  # [5.3.1]
        def H(data):
            return hashlib.new(self.hash_name, data).digest()

        new = hashlib.new(self.hash_name)
        ell = -(-length // new.digest_size)
        assert ell <= 255 and length <= 65535 and len(dst) <= 255
        dst_prime = dst + i2osp(len(dst), 1)
        b0 = H(bytes(new.block_size) + msg + i2osp(length, 2) + b"\0" + dst_prime)
        b = [H(b0 + b"\1" + dst_prime)]
        for i in range(2, ell + 1):
            b.append(H(bytes(x ^ y for x, y in zip(b0, b[-1])) + i2osp(i, 1) + dst_prime))
        return b"".join(b)[:length]

    def map_to_curve_simple_swu(self, u):  # [6.6.2]
        E, p, Z = self.curve, self.curve.p, self.Z
        A, B = -3, E.b
        tv1 = pow(Z * Z * u**4 + Z * u * u, p - 2, p)  # inv0
        x1 = -B * pow(A, -1, p) * (1 + tv1) % p
        if tv1 == 0:
            x1 = B * pow(Z * A, -1, p) % p
        x2 = Z * u * u * x1 % p
        square = E.is_square(E.g(x1))
        x = x1 if square else x2
        y = E.sqrt(E.g(x))
        assert y * y % p == E.g(x)
        if u % 2 != y % 2:  # sgn0
            y = -y % p
        return (x, y), x1, square

    def encode_to_curve(self, msg, dst):  # [3], cofactor 1
        uniform_bytes = self.expand_message_xmd(msg, dst, self.L)
        u = os2ip(uniform_bytes) % self.curve.p
        Q, x1, square = self.map_to_curve_simple_swu(u)
        return Q, {"uniform_bytes": uniform_bytes, "u": u, "x1": x1, "gx1_is_square": square, "Q": Q}


H2C_P256 = HashToCurve("P256_XMD:SHA-256_SSWU_NU_", P256, "sha256", 128, -10)  # [8.2]
H2C_P384 = HashToCurve("P384_XMD:SHA-384_SSWU_NU_", P384, "sha384", 192, -12)  # [8.3]
H2C_P521 = HashToCurve("P521_XMD:SHA-512_SSWU_NU_", P521, "sha512", 256, -4)  # [8.4]


# --- RFC 9381, 5 --------------------------------------------------------------------------------------------------

class Suite:
    def __init__(self, name, suite_string, curve, hash_name, c_len, h2c=None):
        self.name, self.suite_string, self.curve = name, suite_string, curve
        self.hash_name, self.c_len, self.h2c = hash_name, c_len, h2c
        self.h_len = hashlib.new(hash_name).digest_size
        assert h2c or self.h_len >= curve.f_len  # [5.4.1.1], so there is no TAI suite with P-521 and SHA-512
        self.pi_len = curve.pt_len + c_len + curve.q_len

    def hash(self, data):
        return hashlib.new(self.hash_name, data).digest()

    def encode_to_curve(self, salt, alpha):
        if self.h2c:  # [5.4.1.2]
            dst = b"ECVRF_" + self.h2c.suite_id.encode() + self.suite_string
            return self.h2c.encode_to_curve(salt + alpha, dst)
        for ctr in range(256):  # [5.4.1.1]
            s = self.hash(self.suite_string + b"\1" + salt + alpha + i2osp(ctr, 1) + b"\0")
            H = self.curve.string_to_point(b"\2" + s)
            if H != INVALID:
                return H, {"ctr": ctr}

    def challenge(self, *points):  # [5.4.3]
        data = b"".join(map(self.curve.point_to_string, points))
        return os2ip(self.hash(self.suite_string + b"\2" + data + b"\0")[: self.c_len])

    def beta(self, Gamma):  # [5.2]
        return self.hash(self.suite_string + b"\3" + self.curve.point_to_string(Gamma) + b"\0")

    def prove(self, x, alpha, k=None):
        """[5.1] All values on the way. A nonce k is given only for one of the proofs that have to be refused."""
        E = self.curve
        Y = E.mul(x, E.B)
        PK = E.point_to_string(Y)
        H, steps = self.encode_to_curve(PK, alpha)
        h_string = E.point_to_string(H)
        Gamma = E.mul(x, H)
        k = k or nonce_rfc6979(E.q, self.hash_name, x, h_string)
        U, V = E.mul(k, E.B), E.mul(k, H)
        c = self.challenge(Y, H, Gamma, U, V)
        s = (k + c * x) % E.q
        pi = E.point_to_string(Gamma) + i2osp(c, self.c_len) + i2osp(s, E.q_len)
        return {"SK": i2osp(x, E.q_len), "PK": PK, "alpha": alpha, **steps, "H": h_string, "k": i2osp(k, E.q_len),
                "kB": E.point_to_string(U), "kH": E.point_to_string(V), "pi": pi, "beta": self.beta(Gamma)}

    def verify(self, PK, alpha, pi):
        """[5.3] with validate_key = TRUE. Gives ("VALID", beta) or ("INVALID", the step that refused)."""
        E = self.curve
        Y = E.string_to_point(PK)
        if Y == INVALID:
            return INVALID, "key"
        if Y is None:  # [5.4.5]
            return INVALID, "validate_key"
        if len(pi) != self.pi_len:  # [5.4.4]
            return INVALID, "length"
        Gamma = E.string_to_point(pi[: E.pt_len])
        if Gamma == INVALID:
            return INVALID, "Gamma"
        c = os2ip(pi[E.pt_len : E.pt_len + self.c_len])
        s = os2ip(pi[E.pt_len + self.c_len :])
        if s >= E.q:
            return INVALID, "s"
        H, _ = self.encode_to_curve(PK, alpha)
        U = E.sub(E.mul(s, E.B), E.mul(c, Y))
        V = E.sub(E.mul(s, H), E.mul(c, Gamma))
        if c != self.challenge(Y, H, Gamma, U, V):
            return INVALID, "c"
        return "VALID", self.beta(Gamma)


P256_TAI = Suite("ECVRF-P256-SHA256-TAI", b"\1", P256, "sha256", 16)
P256_SSWU = Suite("ECVRF-P256-SHA256-SSWU", b"\2", P256, "sha256", 16, H2C_P256)
P384_TAI = Suite("ECVRF-P384-SHA384-TAI", b"\5", P384, "sha384", 24)
P384_SSWU = Suite("ECVRF-P384-SHA384-SSWU", b"\6", P384, "sha384", 24, H2C_P384)
P521_SSWU = Suite("ECVRF-P521-SHA512-SSWU", b"\7", P521, "sha512", 33, H2C_P521)


# --- What the RFCs print ------------------------------------------------------------------------------------------

PLAN = {
    "RFC 6979, A.2.5: P-256, public key, k and r of 10 signatures": 2 + 10 * 2,
    "RFC 6979, A.2.6: P-384, public key, k and r of 10 signatures": 2 + 10 * 2,
    "RFC 6979, A.2.7: P-521, public key, k and r of 10 signatures": 2 + 10 * 2,
    "RFC 9380, J.1.2: 5 messages for P-256, u, Q and P": 5 * 5,
    "RFC 9380, J.2.2: 5 messages for P-384, u, Q and P": 5 * 5,
    "RFC 9380, J.3.2: 5 messages for P-521, u, Q and P": 5 * 5,
    "RFC 9381, B.1: 3 vectors of ECVRF-P256-SHA256-TAI, all values": 3 * 9,
    "RFC 9381, B.2: 3 vectors of ECVRF-P256-SHA256-SSWU, all values": 3 * 12,
    "NIST, ECDSA with P-384: public key": 1,
    "NIST, ECDSA with P-521: public key": 1,
    "ECVRF-P384-SHA384-TAI: 3 proofs accepted": 3,
    "ECVRF-P384-SHA384-SSWU: 3 proofs accepted": 3,
    "ECVRF-P521-SHA512-SSWU: 3 proofs accepted": 3,
    "ECVRF-P384-SHA384-TAI: refused": 3 * 18 + 1,
    "ECVRF-P384-SHA384-SSWU: refused": 3 * 18 + 1,
    "ECVRF-P521-SHA512-SSWU: refused": 3 * 21,
}


class Check:
    """Compares and counts. Stops at the first value that differs."""

    def __init__(self):
        self.done = dict.fromkeys(PLAN, 0)

    def equal(self, group, what, got, want):
        if got != want:
            got, want = (v.hex() if isinstance(v, bytes) else v for v in (got, want))
            sys.exit(f"{group}, {what}: got {got}, expected {want}")
        self.done[next(name for name in PLAN if name.startswith(group))] += 1

    def finish(self):
        print("| make.py | planned | done |\n|---|---:|---:|")
        for name, planned in PLAN.items():
            print(f"| {name} | {planned} | {self.done[name]} |")
        if self.done != PLAN:
            sys.exit("not every planned case was done")


def section(text, heading, end):
    start = text.index("\n" + heading)
    return text[start : text.index("\n" + end, start)].splitlines()


def value(lines, label):
    """What stands after "label =", with the lines below it that hold nothing but hex digits."""
    for i, line in enumerate(lines):
        if line.strip().startswith(label + " ="):
            parts = [line.split("=")[-1].split("(")[0].strip()]
            for more in lines[i + 1 :]:
                if not re.fullmatch(r"[0-9A-Fa-f]+", more.strip()):
                    break
                parts.append(more.strip())
            digits = "".join(parts)
            return bytes.fromhex("0" * (len(digits) % 2) + digits)  # RFC 6979 prints 131 digits for P-521
    sys.exit(f"{label} not found")


def check_rfc9381(text, check):
    for suite, heading, end in ((P256_TAI, "B.1.  ECVRF-P256-SHA256-TAI", "B.2."),
                                (P256_SSWU, "B.2.  ECVRF-P256-SHA256-SSWU", "B.3.")):
        where = "RFC 9381, " + heading[:3]
        lines = section(text, heading, end)
        starts = [i for i, line in enumerate(lines) if re.fullmatch(r" +Example \d+:", line)] + [len(lines)]
        for a, b in zip(starts, starts[1:]):
            example = lines[a:b]
            SK, alpha = value(example, "SK = x"), value(example, "alpha")
            got = suite.prove(os2ip(SK), alpha)
            for ours, theirs in (("PK", "PK"), ("H", "H"), ("k", "k"), ("kB", "U = k*B"), ("kH", "V = k*H"),
                                 ("pi", "pi"), ("beta", "beta")):
                check.equal(where, ours, got[ours], value(example, theirs))
            if suite.h2c:
                check.equal(where, "uniform_bytes", got["uniform_bytes"], value(example, "In SSWU: uniform_bytes"))
                check.equal(where, "u", i2osp(got["u"], 32), value(example, "In SSWU: u"))
                check.equal(where, "x1", i2osp(got["x1"], 32), value(example, "In SSWU: x1"))
                printed = re.search(r"gx1 is a (nonsquare|square)", "\n".join(example)).group(1)
                check.equal(where, "gx1", got["gx1_is_square"], printed == "square")
            else:
                printed = re.search(r"try_and_increment succeeded on ctr = (\d+)", "\n".join(example)).group(1)
                check.equal(where, "ctr", got["ctr"], int(printed))
            check.equal(where, "verify", suite.verify(got["PK"], alpha, value(example, "pi")),
                        ("VALID", value(example, "beta")))


def check_rfc9380(text, check):
    for h2c, heading, end in ((H2C_P256, "J.1.2.", "J.2."), (H2C_P384, "J.2.2.", "J.3."), (H2C_P521, "J.3.2.", "J.4.")):
        fields = []
        for line in section(text, heading, end)[2:]:
            new = re.match(r"   (\S+) += ?(.*)", line)
            if new:
                fields.append(list(new.groups()))
            elif line.strip():
                fields[-1][1] += line.strip()
        assert fields[0] == ["suite", h2c.suite_id] and fields[1][0] == "dst"
        dst = fields[1][1].encode()
        for i in range(2, len(fields), 6):
            case = dict(fields[i : i + 6])
            Q, steps = h2c.encode_to_curve(case["msg"].encode(), dst)
            got = {"P.x": Q[0], "P.y": Q[1], "u[0]": steps["u"], "Q.x": steps["Q"][0], "Q.y": steps["Q"][1]}
            for name, number in got.items():
                check.equal("RFC 9380, " + heading[:-1], name, number, int(case[name], 16))


def check_rfc6979(text, check):
    text = re.sub(r"\n+Pornin +Informational +\[Page \d+\]\n\f?\n*RFC 6979 .*\n+", "\n\n", text)
    for E, heading, end in ((P256, "A.2.5.", "A.2.6."), (P384, "A.2.6.", "A.2.7."), (P521, "A.2.7.", "A.2.8.")):
        where = "RFC 6979, " + heading[:-1]
        lines = section(text, heading, end)
        x = os2ip(value(lines, "x"))
        U = E.mul(x, E.B)
        check.equal(where, "Ux", i2osp(U[0], E.f_len), value(lines, "Ux"))
        check.equal(where, "Uy", i2osp(U[1], E.f_len), value(lines, "Uy"))
        for i, line in enumerate(lines):
            case = re.fullmatch(r' +With SHA-(\d+), message = "(\w+)":', line)
            if case:
                hash_name, m = "sha" + case.group(1), case.group(2).encode()
                k = nonce_rfc6979(E.q, hash_name, x, m)
                r = E.mul(k, E.B)[0] % E.q
                check.equal(where, "k " + hash_name, i2osp(k, E.q_len), value(lines[i:], "k"))
                check.equal(where, "r " + hash_name, i2osp(r, E.q_len), value(lines[i:], "r"))


# --- The new vectors ----------------------------------------------------------------------------------------------

EXAMPLES = "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/"
SAMPLE, TEST, LONG = b"sample", b"test", b"Example using ECDSA key from Appendix L.4.2 of ANSI.X9-62-2005"


class Keys:
    """Two published test keys for a curve: x of RFC 6979, and D of NIST's ECDSA example, whose public key is known too."""

    def __init__(self, curve, hash_name, appendix, x, d, qx, qy):
        self.curve, self.name, self.appendix, self.d, self.Q = curve, f"{curve.name} with {hash_name}", appendix, d, (qx, qy)
        file = curve.name.replace("-", "") + "_" + hash_name.replace("-", "") + ".pdf"
        rfc = f"RFC 6979, Appendix {appendix}"
        nist = f"NIST, Examples with Intermediate Values, ECDSA, {self.name}, value D, {EXAMPLES}{file}"
        self.cases = ((x, rfc, SAMPLE), (x, rfc, TEST), (d, nist, LONG))


KEYS_P384 = Keys(
    P384, "SHA-384", "A.2.6",
    0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5,
    0xF92C02ED629E4B48C0584B1C6CE3A3E3B4FAAE4AFC6ACB0455E73DFC392E6A0AE393A8565E6B9714D1224B57D83F8A08,
    0x3BF701BC9E9D36B4D5F1455343F09126F2564390F2B487365071243C61E6471FB9D2AB74657B82F9086489D9EF0F5CB5,
    0xD1A358EAFBF952E68D533855CCBDAA6FF75B137A5101443199325583552A6295FFE5382D00CFCDA30344A9B5B68DB855,
)
KEYS_P521 = Keys(
    P521, "SHA-512", "A.2.7",
    0x0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75CAA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83538,
    0x100085F47B8E1B8B11B7EB33028C0B2888E304BFC98501955B45BBA1478DC184EEEDF09B86A5F7C21994406072787205E69A63709FE35AA93BA333514B24F961722,
    0x98E91EEF9A68452822309C52FAB453F5F117C1DA8ED796B255E9AB8F6410CCA16E59DF403A6BDC6CA467A37056B1E54B3005D8AC030DECFEB68DF18B171885D5C4,
    0x164350C321AECFC1CCA1BA4364C9B15656150B4B78D6A48D7D28E7F31985EF17BE8554376B72900712C4B83AD668327231526E313F5F092999A4632FD50D946BC2E,
)
MORE = 256


def more_cases(suite, keys):
    """MORE proofs, so that rare forms such as leading zeros are met too. Only one hash value over all of them goes into
    the file, with the rule for keys and inputs."""
    def H(data):
        return hashlib.new(suite.hash_name, data).digest()

    total = b""
    for i in range(MORE):
        x = os2ip(H(b"ECVRF test key" + i2osp(i, 2))) % suite.curve.q
        if suite.curve is P521:
            x = keys.cases[2 * (i % 2)][0]
        got = suite.prove(x, H(b"ECVRF test alpha" + i2osp(i, 2))[: i % (suite.h_len + 1)])
        total += got["PK"] + got["pi"] + got["beta"]
    return H(total)


def refusals(suite, other, vector, other_key):
    """Name, key, alpha, pi and the step of verify that has to refuse them."""
    E, PK, alpha, pi = suite.curve, vector["PK"], vector["alpha"], vector["pi"]
    Gamma, c, s = pi[: E.pt_len], pi[E.pt_len : -E.q_len], pi[-E.q_len :]
    off = os2ip(Gamma[1:])
    while E.is_square(E.g(off)):
        off += 1
    off_curve = b"\2" + i2osp(off, E.f_len)
    small = next(x for x in range(1000) if E.is_square(E.g(x)))
    not_reduced = b"\2" + i2osp(small + E.p, E.f_len)

    def flip(octets):
        return octets[:-1] + bytes([octets[-1] ^ 1])

    cases = [
        ("alpha, last bit changed", PK, flip(alpha), pi, "c"),
        ("alpha, one octet more", PK, alpha + b"\0", pi, "c"),
        ("Gamma, the negative point", PK, alpha, flip(Gamma[:1]) + Gamma[1:] + c + s, "c"),
        ("c, last bit changed", PK, alpha, Gamma + flip(c) + s, "c"),
        ("s, last bit changed", PK, alpha, Gamma + c + flip(s), "c"),
        ("another key", other_key, alpha, pi, "c"),
        ("s = q", PK, alpha, Gamma + c + i2osp(E.q, E.q_len), "s"),
        ("s = 2^(8*qLen) - 1", PK, alpha, Gamma + c + b"\xff" * E.q_len, "s"),
        ("Gamma not on the curve", PK, alpha, off_curve + c + s, "Gamma"),
        ("Gamma, x + p in place of x", PK, alpha, not_reduced + c + s, "Gamma"),
        ("Gamma, ptLen zero octets", PK, alpha, bytes(E.pt_len) + c + s, "Gamma"),
        ("Gamma at infinity, one zero octet", PK, alpha, b"\0" + c + s, "length"),
        ("key not on the curve", off_curve, alpha, pi, "key"),
        ("key, ptLen zero octets", bytes(E.pt_len), alpha, pi, "key"),
        ("key at infinity, one zero octet", b"\0", alpha, pi, "validate_key"),
        ("pi, one octet less", PK, alpha, pi[:-1], "length"),
        ("pi, one octet more", PK, alpha, pi + b"\0", "length"),
        ("proof with another suite_string", PK, alpha, other.prove(os2ip(vector["SK"]), alpha)["pi"], "c"),
    ]
    if has_room(E):
        cases += [
            ("s + q", PK, alpha, Gamma + c + i2osp(os2ip(s) + E.q, E.q_len), "s"),
            ("Gamma, its own x + p", PK, alpha, Gamma[:1] + i2osp(os2ip(Gamma[1:]) + E.p, E.f_len) + c + s, "Gamma"),
            ("key, its own x + p", PK[:1] + i2osp(os2ip(PK[1:]) + E.p, E.f_len), alpha, pi, "key"),
        ]
    return cases


def has_room(E):
    """For P-521 every number + p or + q still fits into the 66 octets. For P-256 and P-384 hardly any does."""
    return 2 * E.p < 1 << 8 * E.f_len


def s_plus_q(suite):
    """For P-384: a good proof whose s is so small that s + q fits into qLen octets, from x = 1 and a small nonce.
    With s + q the equations hold as before, so only the check of s in ECVRF_decode_proof can refuse it."""
    E, alpha = suite.curve, b"sample"
    for k in range(1, 1000):
        good = suite.prove(1, alpha, k)
        s = os2ip(good["pi"][-E.q_len :])
        if s + E.q < 1 << 8 * E.q_len:
            assert suite.verify(good["PK"], alpha, good["pi"])[0] == "VALID"
            return "s + q", good["PK"], alpha, good["pi"][: -E.q_len] + i2osp(s + E.q, E.q_len), "s"


def check_new(suite, other, vectors, check):
    keys = [v["PK"] for v in vectors]
    for v in vectors:
        check.equal(f"{suite.name}: 3 proofs", "verify", suite.verify(v["PK"], v["alpha"], v["pi"]), ("VALID", v["beta"]))
        other_key = next(k for k in keys if k != v["PK"])
        for name, PK, alpha, pi, step in refusals(suite, other, v, other_key):
            check.equal(f"{suite.name}: refused", name, suite.verify(PK, alpha, pi), (INVALID, step))
    if not has_room(suite.curve):
        name, PK, alpha, pi, step = s_plus_q(suite)
        check.equal(f"{suite.name}: refused", name, suite.verify(PK, alpha, pi), (INVALID, step))


# --- Output -------------------------------------------------------------------------------------------------------

def as_json(suite, keys, vectors):
    E = suite.curve

    def plain(v):
        if isinstance(v, bytes):
            return v.hex()
        if isinstance(v, tuple):
            return {"x": plain(v[0]), "y": plain(v[1])}
        if isinstance(v, int) and not isinstance(v, bool):
            return i2osp(v, E.f_len).hex()
        return v

    return {
        "suite": suite.name, "suite_string": suite.suite_string.hex(), "group": E.name,
        "hash": suite.hash_name.replace("sha", "SHA-"), "fLen": E.f_len, "qLen": E.q_len, "ptLen": E.pt_len,
        "cLen": suite.c_len, "hLen": suite.h_len, "cofactor": 1,
        "encode_to_curve": suite.h2c.suite_id if suite.h2c else "try_and_increment",
        "vectors": [{"SK_source": source,
                     **{name: v[name] if name == "ctr" else plain(v[name]) for name in v}}
                    for (_, source, _), v in zip(keys.cases, vectors)],
        "more_cases": {"count": MORE, suite.hash_name: more_cases(suite, keys).hex()},
    }


def as_text(suite, keys, vectors, first):
    """The look of RFC 9381, Appendix B."""
    out = [suite.name, "", f"The example secret keys and messages in Examples {first} and {first + 1} are taken from "
           f"Appendix {keys.appendix} of [RFC6979].", ""]

    def show(label, octets):
        text = octets.hex()
        out.append(label + " =")
        out.extend(text[i : i + 66] for i in range(0, len(text), 66))

    def show_inline(label, octets, note=""):
        text = f"{label} = {octets.hex()}"
        out.extend(text[i : i + 66] for i in range(0, len(text), 66))
        if note:
            joined = f"{out[-1]} {note}"
            out[-1:] = [joined] if len(joined) <= 66 else [out[-1], *textwrap.wrap(note, 66)]

    for n, v in enumerate(vectors, first):
        if n == first + 2:
            out += [f"The example secret key in Example {n} is the key D of NIST's example of ECDSA with "
                    f"{keys.name.replace('with', 'and')} [ECDSA-{suite.curve.name.replace('-', '')}]. The message is that of "
                    "Examples 12 and 15 of [RFC9381].", ""]
        out += [f"Example {n}:", ""]
        show("SK = x", v["SK"])
        show("PK", v["PK"])
        ascii_text = v["alpha"].decode()
        show_inline("alpha", v["alpha"], f'({len(v["alpha"])} bytes; ASCII "{ascii_text}")')
        if suite.h2c:
            show_inline("In SSWU: uniform_bytes", v["uniform_bytes"])
            show("In SSWU: u", i2osp(v["u"], suite.curve.f_len))
            show("In SSWU: x1", i2osp(v["x1"], suite.curve.f_len))
            out.append(f"In SSWU: gx1 is a {'square' if v['gx1_is_square'] else 'nonsquare'}")
        else:
            out.append(f"try_and_increment succeeded on ctr = {v['ctr']}")
        show("H", v["H"])
        show("k", v["k"])
        show("U = k*B", v["kB"])
        show("V = k*H", v["kH"])
        show_inline("pi", v["pi"])
        show("beta", v["beta"])
        out.append("")
    lines = []
    for line in out:
        lines += [line] if len(line) <= 66 else textwrap.wrap(line, 66, break_long_words=False, break_on_hyphens=False)
    return "\n".join("   " + line if line else "" for line in lines)


def write(path, keys, suites, first, check, description, rule):
    made = [(suite, [suite.prove(x, alpha) for x, _, alpha in keys.cases], other) for suite, other in suites]
    for suite, vectors, other in made:
        check_new(suite, other, vectors, check)
    document = {"description": description, "more_cases_rule": rule,
                "suites": [as_json(suite, keys, vectors) for suite, vectors, _ in made]}
    path.with_suffix(".json").write_text(json.dumps(document, indent=2) + "\n")
    texts = [as_text(suite, keys, vectors, first + 3 * n) for n, (suite, vectors, _) in enumerate(made)]
    path.with_suffix(".txt").write_text("\n\n".join(texts))


def main():
    rfcs, out = map(Path, sys.argv[1:3])
    check = Check()
    check_rfc6979((rfcs / "rfc6979.txt").read_text(), check)
    check_rfc9380((rfcs / "rfc9380.txt").read_text(), check)
    check_rfc9381((rfcs / "rfc9381.txt").read_text(), check)
    for keys in (KEYS_P384, KEYS_P521):
        check.equal(f"NIST, ECDSA with {keys.curve.name}", "public key", keys.curve.mul(keys.d, keys.curve.B), keys.Q)

    rule = ("The value is {0} over PK || pi || beta of all cases, one after the other.")
    write(out / "ecvrf-p384", KEYS_P384, ((P384_TAI, P384_SSWU), (P384_SSWU, P384_TAI)), 1, check,
          "Test vectors for two proposed ECVRF ciphersuites (RFC 9381) with P-384. The values of suite_string are "
          "placeholders. All keys are public test values.",
          'Case i, from 0 to count - 1: SK = SHA-384("ECVRF test key" || I2OSP(i, 2)) mod q, alpha = the first (i mod 49) '
          'octets of SHA-384("ECVRF test alpha" || I2OSP(i, 2)). ' + rule.format("SHA-384"))
    other = Suite("suite_string 0x06 instead of 0x07", b"\6", P521, "sha512", 33, H2C_P521)
    write(out / "ecvrf-p521", KEYS_P521, ((P521_SSWU, other),), 7, check,
          "Test vectors for a proposed ECVRF ciphersuite (RFC 9381) with P-521. The value of suite_string is a "
          "placeholder. All keys are public test values.",
          "Case i, from 0 to count - 1: SK is that of the first vector when i is even and that of the third when i is odd, "
          'alpha = the first (i mod 65) octets of SHA-512("ECVRF test alpha" || I2OSP(i, 2)). ' + rule.format("SHA-512"))
    check.finish()


if __name__ == "__main__":
    main()
