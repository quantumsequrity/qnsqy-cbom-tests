#!/usr/bin/env python3
"""Test vectors for SPAKE2 (RFC 9382) with P-384, P-521, edwards25519 and edwards448.

  make.py prove FOLDER   FOLDER has rfc9382.txt, rfc9383.txt and rfc9588.txt. Do their values come back?
  make.py make FOLDER    writes spake2.json, and spake2.txt in the form of RFC 9382, appendix B

Needs Python 3.8 or newer and nothing else. The arithmetic is written to be read. It is slow, and its time
depends on the numbers: for test vectors only.
"""
import hashlib
import hmac
import json
import re
import sys


class Curve:
    """What the two kinds of curve have in common. A point is (x, y), h is the cofactor."""

    def mul(self, k, a):
        r = self.zero
        for bit in bin(k)[2:]:
            r = self.add(r, r)
            if bit == "1":
                r = self.add(r, a)
        return r

    def minus(self, a, b):
        return self.add(a, self.neg(b))

    def generate(self, letter):
        """M and N, RFC 9382, appendix A."""
        blocks, h = [], f"{self.name} point generation seed ({letter})".encode()
        for _ in range(1000):
            while 32 * len(blocks) < self.length:
                h = hashlib.sha256(h).digest()
                blocks.append(h)
            try:
                a = self.decode(self.canon(b"".join(blocks)[: self.length]))
                if a != self.zero and self.mul(self.order, a) == self.zero:
                    return a
            except ValueError:
                pass
            del blocks[0]
        raise ValueError("no point found")


class Weierstrass(Curve):
    """y^2 = x^3 - 3x + b. The point at infinity is None. SEC 1, 2.3.3 and 2.3.4."""

    h, zero = 1, None

    def __init__(self, name, p, b, order, x, y):
        self.name, self.p, self.b, self.order, self.base = name, p, b, order, (x, y)
        self.length = 1 + (p.bit_length() + 7) // 8  # of a compressed point

    def add(self, a, b):
        if a is None or b is None:
            return b if a is None else a
        (x1, y1), (x2, y2), p = a, b, self.p
        if x1 != x2:
            s = (y2 - y1) * pow(x2 - x1, -1, p)
        elif (y1 + y2) % p:
            s = (3 * x1 * x1 - 3) * pow(2 * y1, -1, p)
        else:
            return None
        x = (s * s - x1 - x2) % p
        return x, (s * (x1 - x) - y1) % p

    def neg(self, a):
        return a[0], -a[1] % self.p

    def encode(self, a):
        return b"\4" + b"".join(v.to_bytes(self.length - 1, "big") for v in a)

    def compress(self, a):
        return bytes([2 | a[1] & 1]) + a[0].to_bytes(self.length - 1, "big")

    def decode(self, s):  # the compressed form
        x, p = int.from_bytes(s[1:], "big"), self.p
        square = (x * x * x - 3 * x + self.b) % p
        y = pow(square, (p + 1) // 4, p)
        if len(s) != self.length or s[0] not in (2, 3) or x >= p or y * y % p != square:
            raise ValueError("not a point")
        return x, y if y & 1 == s[0] & 1 else p - y

    def canon(self, s):
        return bytes([s[0] & 1 | 2]) + s[1:]


class Edwards(Curve):
    """a*x^2 + y^2 = 1 + d*x^2*y^2. RFC 8032, 5.1 and 5.2."""

    zero = (0, 1)

    def __init__(self, name, p, a, d, order, h, x, y):
        self.name, self.p, self.a, self.d, self.order, self.h, self.base = name, p, a, d % p, order, h, (x, y)
        self.length = p.bit_length() // 8 + 1

    def add(self, a, b):
        (x1, y1), (x2, y2), p = a, b, self.p
        t = self.d * x1 * x2 * y1 * y2 % p
        x = (x1 * y2 + x2 * y1) * pow(1 + t, -1, p) % p
        return x, (y1 * y2 - self.a * x1 * x2) * pow(1 - t, -1, p) % p

    def neg(self, a):
        return -a[0] % self.p, a[1]

    def encode(self, a):
        return (a[1] | (a[0] & 1) << 8 * self.length - 1).to_bytes(self.length, "little")

    compress = encode

    def decode(self, s):
        n, p, top = int.from_bytes(s, "little"), self.p, 8 * self.length - 1
        sign, y = n >> top, n & (1 << top) - 1
        square = (y * y - 1) * pow(self.d * y * y - self.a, -1, p) % p
        x = pow(square, (p + 1) // 4 if p % 4 == 3 else (p + 3) // 8, p)
        if x * x % p != square:
            x = x * pow(2, (p - 1) // 4, p) % p
        if len(s) != self.length or y >= p or x * x % p != square or (x == 0 and sign):
            raise ValueError("not a point")
        return x if x & 1 == sign else p - x, y

    def canon(self, s):
        return s[:-1] + bytes([s[-1] & 0x80]) if self.length == 57 else s


def number(text):
    return int("".join(text.split()), 16)


P256 = Weierstrass(
    "1.2.840.10045.3.1.7",
    2**256 - 2**224 + 2**192 + 2**96 - 1,
    number("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
    number("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    number("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
    number("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
)
P384 = Weierstrass(
    "1.3.132.0.34",
    2**384 - 2**128 - 2**96 + 2**32 - 1,
    number("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef"),
    number("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
    number("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
    number("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
)
P521 = Weierstrass(
    "1.3.132.0.35",
    2**521 - 1,
    number("""0051 953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e1
                   56193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00"""),
    number("""01ff fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa
                   51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"""),
    number("""00c6 858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dba
                   a14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"""),
    number("""0118 39296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c
                   97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"""),
)
ED25519 = Edwards(
    "edwards25519",
    2**255 - 19,
    -1,
    -121665 * pow(121666, -1, 2**255 - 19),
    2**252 + 27742317777372353535851937790883648493,
    8,
    15112221349535400772501151409588531511454012693041857206046113283949847762202,
    46316835694926478169428394003475163141307993866256225615783033603165251855960,
)
ED448 = Edwards(
    "edwards448",
    2**448 - 2**224 - 1,
    1,
    -39081,
    2**446 - 13818066809895115352007386748515426880336692474882178609894547503885,
    4,
    number("""4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324
              a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e"""),
    number("""693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e
              05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14"""),
)
CURVES = {"P-256": P256, "P-384": P384, "P-521": P521, "edwards25519": ED25519, "edwards448": ED448}
for curve in CURVES.values():
    curve.M, curve.N = curve.generate("M"), curve.generate("N")

APPENDIX_B = "SPAKE2-P256-SHA256-HKDF-HMAC"
SUITES = {
    "SPAKE2-P384-SHA256-HKDF-HMAC": ("P-384", "sha256"),
    "SPAKE2-P384-SHA512-HKDF-HMAC": ("P-384", "sha512"),
    "SPAKE2-P521-SHA512-HKDF-HMAC": ("P-521", "sha512"),
    "SPAKE2-edwards25519-SHA256-HKDF-HMAC": ("edwards25519", "sha256"),
    "SPAKE2-edwards448-SHA512-HKDF-HMAC": ("edwards448", "sha512"),
}
NAMES = [("server", "client"), ("", "client"), ("server", ""), ("", "")]  # as in appendix B
FIELDS = ("w", "x", "pA", "y", "pB", "K", "TT", "Hash(TT)", "Ke", "Ka", "KcA", "KcB", "A conf", "B conf")


def spake2(suite, A, B, w, x, y):
    """RFC 9382, 3.3 and 4, with no additional data (AAD), as in appendix B. Returns the fields as bytes."""
    name, hash_ = SUITES.get(suite) or ("P-256", "sha256")
    c = CURVES[name]
    pA = c.add(c.mul(w, c.M), c.mul(x, c.base))
    pB = c.add(c.mul(w, c.N), c.mul(y, c.base))
    K = c.mul(c.h * x, c.minus(pB, c.mul(w, c.N)))
    assert K == c.mul(c.h * y, c.minus(pA, c.mul(w, c.M)))
    w, x, y = (n.to_bytes((c.order.bit_length() + 7) // 8, "big") for n in (w, x, y))
    pA, pB, K = map(c.encode, (pA, pB, K))
    TT = b"".join(len(s).to_bytes(8, "little") + s for s in (A.encode(), B.encode(), pA, pB, K, w))
    digest = hashlib.new(hash_, TT).digest()
    half = len(digest) // 2
    Ke, Ka = digest[:half], digest[half:]
    # HKDF, RFC 5869, without salt. One block is all that is needed.
    prk = hmac.new(bytes(len(digest)), Ka, hash_).digest()
    okm = hmac.new(prk, b"ConfirmationKeys\1", hash_).digest()
    KcA, KcB = okm[:half], okm[half:]
    confA, confB = (hmac.new(k, TT, hash_).digest() for k in (KcA, KcB))
    return dict(zip(FIELDS, (w, x, pA, y, pB, K, TT, digest, Ke, Ka, KcA, KcB, confA, confB)))


def secret(suite, A, B, letter):
    """The test inputs w, x and y: 128 bytes of SHAKE256 of a sentence, big-endian, modulo the order."""
    sentence = f"RFC 9382, SPAKE2 test vectors, {suite}, A='{A}', B='{B}', {letter}"
    return int.from_bytes(hashlib.shake_256(sentence.encode()).digest(128), "big") % CURVES[SUITES[suite][0]].order


def text(A, B, fields):
    """One vector in the form of appendix B."""
    lines = [f"spake2: A='{A}', B='{B}'"]
    for name, value in fields.items():
        line = f"{name} = 0x{value.hex()}"
        lines += [line[i : i + 70] for i in range(0, len(line), 70)]
    return "\n".join(lines) + "\n"


def make(folder):
    vectors, parts = [], []
    for suite in SUITES:
        part = []
        for A, B in NAMES:
            fields = spake2(suite, A, B, *(secret(suite, A, B, letter) for letter in "wxy"))
            vectors.append({"ciphersuite": suite, "A": A, "B": B, **{k: v.hex() for k, v in fields.items()}})
            part.append(text(A, B, fields))
        parts.append(f"{suite}\n\n" + "\n".join(part))
    with open(f"{folder}/spake2.json", "w") as out:
        json.dump(vectors, out, indent=1)
        out.write("\n")
    with open(f"{folder}/spake2.txt", "w") as out:
        out.write("\n\n".join(parts))
    print(f"{len(vectors)} vectors, {len(SUITES)} ciphersuites")


class Count:
    def __init__(self):
        self.lines, self.wrong = [], 0

    def __call__(self, title, pairs):
        pairs = list(pairs)
        bad = [f"{title}: {name}" for name, a, b in pairs if a != b]
        self.wrong += len(bad) + (not pairs)
        self.lines.append(f"{title}: {len(pairs) - len(bad)} of {len(pairs)} values equal")
        self.lines += bad


def blocks(part, start, value, more):
    """Splits a part of an RFC into its vectors: {name: value}, with the lines of a long value joined."""
    out = []
    for line in part.splitlines():
        if re.match(start, line):
            out.append({"": line.strip()})
            name = None
        elif out and (m := re.match(value, line)):
            name = m[1]
            out[-1][name] = m[2]
        elif out and name and (m := re.match(more, line)):
            out[-1][name] += m[1]
        else:
            name = None
    return out


def prove(folder):
    rfc = {n: open(f"{folder}/rfc{n}.txt").read() for n in (9382, 9383, 9588)}
    count = Count()

    # M and N come out of their seeds, as the three documents print them.
    joined = {n: re.sub(r"\s+", "", rfc[n]) for n in rfc}
    for n, names in {9382: CURVES, 9383: CURVES, 9588: ("P-256", "P-384", "P-521", "edwards25519")}.items():
        pairs = []
        for name in names:
            for letter in "MN":
                point = CURVES[name].compress(getattr(CURVES[name], letter)).hex()
                before = f"SPAKE{letter}Constant:" if n == 9588 else f"{letter}="
                pairs.append((f"{name} {letter}", joined[n].count(before + point), 1))
        count(f"RFC {n}, M and N", pairs)

    # RFC 9382, appendix B: every printed value, and the same names in the same order.
    part = rfc[9382].split("Appendix B.  SPAKE2 Test Vectors\n")[-1].split("\nAcknowledgements\n")[0]
    pairs, names = [], []
    for v in blocks(part, r" spake2: ", r" ([\w() ]+) = 0x([0-9a-f]+)$", r" ([0-9a-f]+)$"):
        A, B = re.findall(r"'(.*?)'", v.pop(""))
        got = spake2(APPENDIX_B, A, B, *(int(v[k], 16) for k in "wxy"))
        v = {k.replace("HASH", "Hash"): value for k, value in v.items()}
        pairs += [(f"A='{A}' B='{B}' {k}", got[k].hex(), v.get(k)) for k in FIELDS if k not in ("w", "x", "y")]
        names.append((f"A='{A}' B='{B}'", tuple(v), FIELDS))
    count("RFC 9382, appendix B", pairs)
    count("RFC 9382, appendix B, names of the values in their order", names)

    # RFC 9383, SPAKE2+: the same M and N. shareP, shareV and Z are pA, pB and K, with w0 for w.
    part = rfc[9383].split("Appendix C.  Test Vectors\n")[-1]
    pairs = []
    for v in blocks(part, r"   \[Context=", r"   (\w+) = 0x([0-9a-f]+)$", r"   ([0-9a-f]+)$"):
        suite = re.search(r"SPAKE2\+-(P\d+)-\S+", v[""])
        c = CURVES[suite[1].replace("P", "P-")]
        w, x, y = (int(v[k], 16) for k in ("w0", "x", "y"))
        X, Y = c.add(c.mul(x, c.base), c.mul(w, c.M)), c.add(c.mul(y, c.base), c.mul(w, c.N))
        pairs += [(f"{suite[0]} {k}", c.encode(a).hex(), v[k]) for k, a in (
            ("shareP", X), ("shareV", Y), ("Z", c.mul(x, c.minus(Y, c.mul(w, c.N)))),
            ("Z", c.mul(y, c.minus(X, c.mul(w, c.M)))))]
        points = [c.encode(a).hex() for a in (c.M, c.N)]
        pairs += [(f"{suite[0]} {k} in TT", v["TT"].count(a), 1) for k, a in zip("MN", points)]
    count("RFC 9383, shares and Z", pairs)

    # RFC 9588, Kerberos: X, Y, T = X + w*M, S = Y + w*N, K. Its scalars have the cofactor in them already.
    part = rfc[9588].split("Appendix C.  Test Vectors\n")[-1]
    pairs = []
    for v in blocks(part, r"   (aes|des|rc4|AES)\S+ (edwards25519|P-)", r"   (w \(reduced multiplier\)|[xyXYTSK]): ([0-9a-f]+)$",
                    r"    +([0-9a-f]+)$"):
        name = re.search(r"P-\d+|edwards25519", v[""])[0]
        c, order = CURVES[name], "little" if name == "edwards25519" else "big"
        w, x, y = (int.from_bytes(bytes.fromhex(v[k]), order) for k in ("w (reduced multiplier)", "x", "y"))
        X, Y = c.mul(x, c.base), c.mul(y, c.base)
        T, S = c.add(X, c.mul(w, c.M)), c.add(Y, c.mul(w, c.N))
        K, K2 = c.mul(x, c.minus(S, c.mul(w, c.N))), c.mul(y, c.minus(T, c.mul(w, c.M)))
        pairs += [(f"{v['']}: {k}", c.compress(a).hex(), v[k]) for k, a in zip("XYTSKK", (X, Y, T, S, K, K2))]
    count("RFC 9588, X, Y, T, S and K", pairs)

    print("\n".join(count.lines))
    return 1 if count.wrong else 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("prove", "make"):
        raise SystemExit(__doc__)
    sys.exit({"prove": prove, "make": make}[sys.argv[1]](sys.argv[2]))
