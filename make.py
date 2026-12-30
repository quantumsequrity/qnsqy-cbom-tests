#!/usr/bin/env python3
"""Test vectors for key blinding with Ed448 and Ed448ph.

  make.py DRAFT.md RFC8032.txt FOLDER

First the program computes published vectors again: Ed25519 from section 10.1 of draft-irtf-cfrg-signature-key-blinding,
Ed448 and Ed448ph from sections 7.4 and 7.5 of RFC 8032. Then it makes the new vectors, checks them, and writes
ed448.txt and ed448.json into FOLDER. A comparison that is missing or different ends the program with an error.

Only the standard library is used. The arithmetic is written to be read, it is not constant time: use it for tests only.
"""
import hashlib
import json
import re
import sys
import textwrap

FIELDS = ("skS", "pkS", "bk", "pkR", "message", "context", "signature")  # names and order of section 10.1


def little(octets):
    return int.from_bytes(octets, "little")


class Curve:
    """a*x^2 + y^2 = 1 + d*x^2*y^2 over GF(p). A point is (X, Y, Z) with x = X/Z and y = Y/Z."""

    def __init__(self, p, a, d, order, size, base):
        self.p, self.a, self.d, self.order, self.size = p, a % p, d % p, order, size
        self.base = (*base, 1)

    def add(self, P, Q):
        """RFC 8032, 5.2.4, with the a of the curve. It is complete: P + P and the neutral point need no other formula."""
        p, (X1, Y1, Z1), (X2, Y2, Z2) = self.p, P, Q
        A = Z1 * Z2 % p
        B = A * A % p
        C = X1 * X2 % p
        D = Y1 * Y2 % p
        E = self.d * C * D % p
        F, G = B - E, B + E
        H = (X1 + Y1) * (X2 + Y2)
        return A * F * (H - C - D) % p, A * G * (D - self.a * C) % p, F * G % p

    def multiply(self, scalar, P):
        Q = (0, 1, 1)
        for bit in bin(scalar)[2:]:
            Q = self.add(Q, Q)
            if bit == "1":
                Q = self.add(Q, P)
        return Q

    def root(self, n):
        """A square root of n, or None. RFC 8032, 5.1.1 and 5.2.1."""
        p = self.p
        if p % 4 == 3:
            x = pow(n, (p + 1) // 4, p)
        else:  # p % 8 == 5
            x = pow(n, (p + 3) // 8, p)
            if x * x % p != n:
                x = x * pow(2, (p - 1) // 4, p) % p
        return x if x * x % p == n else None

    def encode(self, P):
        """RFC 8032, 5.1.2 and 5.2.2."""
        z = pow(P[2], -1, self.p)
        x, y = P[0] * z % self.p, P[1] * z % self.p
        return (y | (x & 1) << (8 * self.size - 1)).to_bytes(self.size, "little")

    def decode(self, octets):
        """RFC 8032, 5.1.3 and 5.2.3."""
        sign, y = divmod(little(octets), 1 << (8 * self.size - 1))
        if len(octets) != self.size or y >= self.p:
            raise ValueError("not a point")
        x = self.root((y * y - 1) * pow(self.d * y * y - self.a, -1, self.p) % self.p)
        if x is None or (x == 0 and sign):
            raise ValueError("not a point")
        return (x if x & 1 == sign else self.p - x), y, 1


EDWARDS25519 = Curve(
    p=2**255 - 19,
    a=-1,
    d=37095705934669439343138083508754565189542113879843219016388785533085940283555,
    order=2**252 + 27742317777372353535851937790883648493,
    size=32,
    base=(15112221349535400772501151409588531511454012693041857206046113283949847762202,
          46316835694926478169428394003475163141307993866256225615783033603165251855960))
EDWARDS448 = Curve(
    p=2**448 - 2**224 - 1,
    a=1,
    d=-39081,
    order=2**446 - 13818066809895115352007386748515426880336692474882178609894547503885,
    size=57,
    base=(224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
          298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660))


class EdDSA:
    """One instance of RFC 8032, with the three functions of the draft."""

    def __init__(self, name, curve, c, n, hash, dom, ph):
        self.name, self.curve, self.size = name, curve, curve.size
        self.c, self.n, self.hash, self.dom, self.ph = c, n, hash, dom, ph

    def expand(self, sk):
        """Steps 1 to 3 of 5.1.5 and 5.2.5: the pruned scalar, and the prefix."""
        h = self.hash(sk)
        low = little(h[:self.size]) % 2**self.n
        return 2**self.n + (low >> self.c << self.c), h[self.size:]

    def public(self, scalar):
        return self.curve.encode(self.curve.multiply(scalar, self.curve.base))

    def public_key(self, sk):
        return self.public(self.expand(sk)[0])

    def challenge(self, *parts):
        return little(self.hash(b"".join(parts))) % self.curve.order

    def finish(self, s, A, prefix, message, C):
        """Sign from step 2 onwards, 5.1.6 and 5.2.6. C is the context of RFC 8032, not the one of the draft."""
        r = self.challenge(self.dom(C), prefix, self.ph(message))
        R = self.public(r)
        k = self.challenge(self.dom(C), R, A, self.ph(message))
        return R + ((r + k * s) % self.curve.order).to_bytes(self.size, "little")

    def sign(self, sk, message, C=b""):
        s, prefix = self.expand(sk)
        return self.finish(s, self.public(s), prefix, message, C)

    def verify(self, pk, message, signature, C=b""):
        """5.1.7 and 5.2.7: [S]B = R + [k]A."""
        R, S = signature[:self.size], little(signature[self.size:])
        if len(signature) != 2 * self.size or S >= self.curve.order:
            return False
        k = self.challenge(self.dom(C), R, pk, self.ph(message))
        try:
            right = self.curve.add(self.curve.decode(R), self.curve.multiply(k, self.curve.decode(pk)))
        except ValueError:
            return False
        return self.public(S) == self.curve.encode(right)

    # Sections 4 and 5 of the draft

    def blind(self, bk, ctx):
        """The hash of blind_ctx: its lower half as a scalar, not pruned, and its upper half as a prefix."""
        h = self.hash(bk + b"\x00" + ctx)
        return little(h[:self.size]), h[self.size:]

    def blind_public_key(self, pk, bk, ctx):
        s, _ = self.blind(bk, ctx)
        return self.curve.encode(self.curve.multiply(s, self.curve.decode(pk)))

    def unblind_public_key(self, pkR, bk, ctx):
        s, _ = self.blind(bk, ctx)
        return self.curve.encode(self.curve.multiply(pow(s, -1, self.curve.order), self.curve.decode(pkR)))

    def blind_key_sign(self, skS, bk, ctx, message):
        s1, prefix1 = self.expand(skS)
        s2, prefix2 = self.blind(bk, ctx)
        s = s1 * s2 % self.curve.order
        return self.finish(s, self.public(s), prefix1 + prefix2, message, C=b"")


def sha512(x):
    return hashlib.sha512(x).digest()


def shake256(x, length=114):
    return hashlib.shake_256(x).digest(length)


def dom4(flag):
    return lambda C: b"SigEd448" + bytes([flag, len(C)]) + C


ED25519 = EdDSA("Ed25519", EDWARDS25519, 3, 254, sha512, lambda C: b"", lambda m: m)
ED448 = EdDSA("Ed448", EDWARDS448, 2, 447, shake256, dom4(0), lambda m: m)
ED448PH = EdDSA("Ed448ph", EDWARDS448, 2, 447, shake256, dom4(1), lambda m: shake256(m, 64))


class Count:
    """Counts comparisons. close() ends the program when one was different, or when there were more or less than planned."""

    def __init__(self, title, planned):
        self.title, self.planned, self.done, self.bad = title, planned, 0, 0

    def check(self, ok, what):
        self.done += 1
        if not ok:
            self.bad += 1
            print(f"  different: {what}")

    def close(self):
        print(f"{self.title}: {self.done} of {self.planned} comparisons, {self.bad} different")
        if self.bad or self.done != self.planned:
            sys.exit("make.py: failed, nothing is written")


# The form of section 10.1

def block(comment, v):
    lines = [textwrap.fill(f"{name}: {v[name].hex()}", 72) for name in FIELDS]
    return "\n".join(["~~~", f"// {comment}", "", *lines, "~~~", ""])


def unhex(lines):
    return bytes.fromhex("".join(lines.split()))


def draft_vectors(markdown):
    """The blocks of section 10.1: the text as it stands there, the comment, the fields."""
    section = markdown.split("\n## Ed25519 Test Vectors\n")[1].split("\n## ")[0]
    for text in re.findall(r"^~~~\n.*?^~~~\n", section, re.M | re.S):
        comment, _, lines = text.removeprefix("~~~\n// ").removesuffix("~~~\n").partition("\n\n")
        parts = re.split(r"^(\w+):", lines, flags=re.M)[1:]
        yield text, comment, {name: unhex(value) for name, value in zip(parts[::2], parts[1::2], strict=True)}


def rfc_vectors(text):
    """Sections 7.4 and 7.5 of RFC 8032, without the lines between two pages."""
    text = text.split("\n7.4.  Test Vectors for Ed448\n")[1].split("\n8.  Security Considerations\n")[0]
    text = re.sub(r"^(Josefsson & Liusvaara|RFC 8032) .*$|\f", "", text, flags=re.M)
    for part in re.split(r"^ +-----(?=\S)", text, flags=re.M)[1:]:
        title, _, rest = part.partition("\n")
        parts = re.split(r"^ +([A-Z ]+)(?: \(length (\d+) bytes?\))?:", rest.partition("   -----")[0], flags=re.M)[1:]
        v = {"title": title, "CONTEXT": b""}
        for name, length, value in zip(parts[::3], parts[1::3], parts[2::3], strict=True):
            v[name] = value.strip() if name == "ALGORITHM" else unhex(value)
            if length and len(v[name]) != int(length):
                raise ValueError(f"{title}: {name} is not {length} bytes long")
        yield v


def prove(markdown, rfc):
    count = Count("Ed25519, section 10.1 of the draft, 4 vectors", 24)
    for n, (text, comment, v) in enumerate(draft_vectors(markdown), 1):
        what = f"vector {n}, "
        skS, pkS, bk, pkR, message, ctx, signature = (v[name] for name in FIELDS)
        count.check(ED25519.public_key(skS) == pkS, what + "pkS")
        count.check(ED25519.blind_public_key(pkS, bk, ctx) == pkR, what + "pkR")
        count.check(ED25519.blind_key_sign(skS, bk, ctx, message) == signature, what + "signature")
        count.check(ED25519.unblind_public_key(pkR, bk, ctx) == pkS, what + "UnblindPublicKey")
        count.check(ED25519.verify(pkR, message, signature), what + "Verify")
        count.check(block(comment, v) == text, what + "the text of the block")
    count.close()

    for scheme, section, vectors in ((ED448, "7.4", 9), (ED448PH, "7.5", 2)):
        count = Count(f"{scheme.name}, section {section} of RFC 8032, {vectors} vectors", 3 * vectors)
        for v in rfc_vectors(rfc):
            if v["ALGORITHM"] == scheme.name:
                sk, pk, message, C = v["SECRET KEY"], v["PUBLIC KEY"], v["MESSAGE"], v["CONTEXT"]
                count.check(scheme.public_key(sk) == pk, v["title"] + ", public key")
                count.check(scheme.sign(sk, message, C) == v["SIGNATURE"], v["title"] + ", signature")
                count.check(scheme.verify(pk, message, v["SIGNATURE"], C), v["title"] + ", verify")
        count.close()


# The new vectors

CASES = (  # comment, is bk zero, length of the context: the four cases of section 10.1
    ("Private key and blind seed, empty context", False, 0),
    ("Private key seed and zero blind seed, empty context", True, 0),
    ("Private key and blind seed, non-empty context", False, 32),
    ("Private key seed and zero blind seed, non-empty context", True, 32),
)


def seed(scheme, number, name, length):
    """Nothing goes in but a sentence. README.md lists them."""
    sentence = f"draft-irtf-cfrg-signature-key-blinding, {scheme.name} test vector {number}, {name}"
    return shake256(sentence.encode("ascii"), length)


def vector(scheme, number, zero, length):
    skS = seed(scheme, number, "skS", 57)
    bk = bytes(57) if zero else seed(scheme, number, "bk", 57)
    ctx = seed(scheme, number, "context", length) if length else b""
    message, pkS = b"hello world", scheme.public_key(skS)
    values = skS, pkS, bk, scheme.blind_public_key(pkS, bk, ctx), message, ctx, scheme.blind_key_sign(skS, bk, ctx, message)
    return dict(zip(FIELDS, values, strict=True))


def changed(octets):
    """Every string that differs from this one in one octet. One octet is added to an empty string."""
    for i in range(len(octets)):
        yield octets[:i] + bytes([octets[i] ^ 0x80]) + octets[i + 1:]
    if not octets:
        yield b"\x80"


def check(scheme, vectors):
    good = Count(f"{scheme.name}, 4 new vectors", 12)
    bad = Count(f"{scheme.name}, one octet changed", 4 * (11 + 114 + 57 + 57) + 2 * 32 + 2)
    for n, v in enumerate(vectors, 1):
        what = f"vector {n}, "
        skS, pkS, bk, pkR, message, ctx, signature = (v[name] for name in FIELDS)
        s = scheme.expand(skS)[0] * scheme.blind(bk, ctx)[0]
        good.check(scheme.public(s % scheme.curve.order) == pkR, what + "pkR from the private keys")
        good.check(scheme.unblind_public_key(pkR, bk, ctx) == pkS, what + "UnblindPublicKey")
        good.check(scheme.verify(pkR, message, signature), what + "Verify")
        for x in changed(message):
            bad.check(not scheme.verify(pkR, x, signature), what + "message")
        for x in changed(signature):
            bad.check(not scheme.verify(pkR, message, x), what + "signature")
        for x in changed(pkR):
            bad.check(not scheme.verify(x, message, signature), what + "pkR")
        for x in changed(bk):
            bad.check(scheme.blind_public_key(pkS, x, ctx) != pkR, what + "bk")
        for x in changed(ctx):
            bad.check(scheme.blind_public_key(pkS, bk, x) != pkR, what + "context")
    good.close()
    bad.close()


SECTION = """\
## {name} Test Vectors

This section contains test vectors for {name} as described in {{{{RFC8032}}}}.
Each test vector lists the signing key (skS), blind key (bk), and
public key (pkS) encoded as hexadecimal strings.
The skS and bk values are 57-octet strings representing the private signing key
seed (as in {{{{Section 5.2.5 of RFC8032}}}}) and the blind seed, which are hashed
to derive the signing and blinding scalars.
The public key pkS is serialized as described in {{{{Section 5.2.2 of RFC8032}}}}.
Each test vector also includes the blinded public key (pkR) computed from skS and
bk, serialized similarly to pkS and encoded as a hexadecimal string. Finally, each vector
includes the message and signature values, each encoded as hexadecimal strings.
The signature is encoded as specified in {{{{Section 5.2.6 of RFC8032}}}}.
The context is the value `ctx` of BlindPublicKey and BlindKeySign. The context string
of {name} itself, the input C of {{{{Section 5.2.6 of RFC8032}}}}, is empty.

"""


def main(markdown, rfc, folder):
    prove(open(markdown, encoding="utf-8").read(), open(rfc, encoding="utf-8").read())
    sections, records = [], []
    for scheme in (ED448, ED448PH):
        vectors = [vector(scheme, n, zero, length) for n, (_, zero, length) in enumerate(CASES, 1)]
        check(scheme, vectors)
        blocks = [block(comment, v) for (comment, *_), v in zip(CASES, vectors, strict=True)]
        sections.append(SECTION.format(name=scheme.name) + "\n".join(blocks))
        records += [{"algorithm": scheme.name, "vector": n} | {name: v[name].hex() for name in FIELDS}
                    for n, v in enumerate(vectors, 1)]
    with open(f"{folder}/ed448.txt", "w", encoding="ascii") as f:
        f.write("\n".join(sections))
    with open(f"{folder}/ed448.json", "w", encoding="ascii") as f:
        f.write(json.dumps(records, indent=2) + "\n")
    print(f"ed448.txt and ed448.json: {len(records)} vectors written")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
