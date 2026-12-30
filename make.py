#!/usr/bin/env python3
"""HPKE test vectors for DHKEM(P-384, HKDF-SHA384), KEM 0x0011.

  make.py prove test-vectors.json            recompute every vector of the file from its seeds, compare every field
  make.py make FOLDER                        write p384.json (16) and p384-sha384.json (8) into FOLDER
  make.py add test-vectors.json NEW.json     put the 16 between P-256 and P-521, leave every other byte alone

The names of the functions are those of draft-ietf-hpke-hpke-06, the numbers in brackets are its sections.
The package "cryptography" does ECDH and the AEADs. HKDF, the labels, DeriveKeyPair and the key schedule are here.
"""
import hashlib
import hmac
import json
import sys

from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# The same in all 64 vectors of the file (prove checks it).
INFO = b"Ode on a Grecian Urn"
PT = b"Beauty is truth, truth beauty"
PSK = bytes.fromhex("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82")
PSK_ID = b"Ennyn Durin aran Moria"
ENCRYPTIONS = 257
EXPORTS = ((b"", 32), (b"\0", 32), (b"TestContext", 32))

HASH = {1: "sha256", 2: "sha384", 3: "sha512"}  # KDF ids, 7.2
AEAD = {1: (AESGCM, 16), 2: (AESGCM, 32), 3: (ChaCha20Poly1305, 32), 0xFFFF: (None, 0)}  # AEAD ids and Nk, 7.3
NN = 12


def i2osp(n, w):
    return n.to_bytes(w, "big")


class Kdf:
    """HKDF (RFC 5869) with the labels of 4.4. suite_id says where it is used."""

    def __init__(self, kdf_id, suite_id):
        self.hash = HASH[kdf_id]
        self.nh = hashlib.new(self.hash).digest_size
        self.suite_id = suite_id

    def extract(self, salt, ikm):
        return hmac.digest(salt or bytes(self.nh), ikm, self.hash)

    def expand(self, prk, info, length):
        out = block = b""
        n = 1
        while len(out) < length:
            block = hmac.digest(prk, block + info + bytes([n]), self.hash)
            out += block
            n += 1
        return out[:length]

    def labeled_extract(self, salt, label, ikm):
        return self.extract(salt, b"HPKE-v1" + self.suite_id + label + ikm)

    def labeled_expand(self, prk, label, info, length):
        return self.expand(prk, i2osp(length, 2) + b"HPKE-v1" + self.suite_id + label + info, length)


class Nist:
    """P-256, P-384, P-521: 7.1.1 to 7.1.3."""

    def __init__(self, curve, nsk, bitmask, order):
        self.curve, self.nsk, self.bitmask, self.order = curve, nsk, bitmask, order

    def derive(self, kdf, ikm):
        dkp_prk = kdf.labeled_extract(b"", b"dkp_prk", ikm)
        for counter in range(256):
            candidate = bytearray(kdf.labeled_expand(dkp_prk, b"candidate", i2osp(counter, 1), self.nsk))
            candidate[0] &= self.bitmask
            if 0 < int.from_bytes(candidate, "big") < self.order:
                return bytes(candidate)
        raise ValueError("DeriveKeyPairError")

    def key(self, sk):
        return ec.derive_private_key(int.from_bytes(sk, "big"), self.curve)

    def public(self, sk):
        return self.key(sk).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def dh(self, sk, pk):
        return self.key(sk).exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(self.curve, pk))


class Montgomery:
    """X25519 and X448: 7.1.1 to 7.1.3."""

    def __init__(self, private, public, nsk):
        self.private, self.point, self.nsk = private, public, nsk

    def derive(self, kdf, ikm):
        return kdf.labeled_expand(kdf.labeled_extract(b"", b"dkp_prk", ikm), b"sk", b"", self.nsk)

    def public(self, sk):
        return self.private.from_private_bytes(sk).public_key().public_bytes_raw()

    def dh(self, sk, pk):
        return self.private.from_private_bytes(sk).exchange(self.point.from_public_bytes(pk))


# KEM id: group, KDF of the KEM, Nsecret. Table 2 and 7.1.3.
KEM = {
    0x0010: (Nist(ec.SECP256R1(), 32, 0xFF, 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551), 1, 32),
    0x0011: (Nist(ec.SECP384R1(), 48, 0xFF, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973), 2, 48),
    0x0012: (Nist(ec.SECP521R1(), 66, 0x01, 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409), 3, 64),
    0x0020: (Montgomery(x25519.X25519PrivateKey, x25519.X25519PublicKey, 32), 1, 32),
    0x0021: (Montgomery(x448.X448PrivateKey, x448.X448PublicKey, 56), 3, 64),
}


def vector(mode, kem_id, kdf_id, aead_id, ikm_r, ikm_e):
    """One entry of the file, computed from the ids and the two seeds. Order of the fields as in the file."""
    group, kem_kdf, nsecret = KEM[kem_id]
    kem = Kdf(kem_kdf, b"KEM" + i2osp(kem_id, 2))  # 4.5: the KDF of the KEM, not of the ciphersuite
    sk_r, sk_e = group.derive(kem, ikm_r), group.derive(kem, ikm_e)
    pk_r, pk_e = group.public(sk_r), group.public(sk_e)
    enc = pk_e

    # 4.5 and C.1: EncapDerand(pkR, ikmE)
    dh = group.dh(sk_e, pk_r)
    if dh != group.dh(sk_r, enc):
        raise ValueError("sender and receiver disagree")
    shared_secret = kem.labeled_expand(kem.labeled_extract(b"", b"eae_prk", dh), b"shared_secret", enc + pk_r, nsecret)

    # 5.1: CombineSecrets_TwoStage
    psk, psk_id = (PSK, PSK_ID) if mode else (b"", b"")
    kdf = Kdf(kdf_id, b"HPKE" + i2osp(kem_id, 2) + i2osp(kdf_id, 2) + i2osp(aead_id, 2))
    context = i2osp(mode, 1) + kdf.labeled_extract(b"", b"psk_id_hash", psk_id) + kdf.labeled_extract(b"", b"info_hash", INFO)
    secret = kdf.labeled_extract(shared_secret, b"secret", psk)
    cipher, nk = AEAD[aead_id]
    key = kdf.labeled_expand(secret, b"key", context, nk)
    base_nonce = kdf.labeled_expand(secret, b"base_nonce", context, NN if cipher else 0)
    exporter_secret = kdf.labeled_expand(secret, b"exp", context, kdf.nh)

    v = {"mode": mode, "kem_id": kem_id, "kdf_id": kdf_id, "aead_id": aead_id, "info": INFO.hex(),
         "ikmR": ikm_r.hex(), "ikmE": ikm_e.hex(), "skRm": sk_r.hex(), "skEm": sk_e.hex()}
    if mode:
        v |= {"psk": psk.hex(), "psk_id": psk_id.hex()}
    v |= {"pkRm": pk_r.hex(), "pkEm": pk_e.hex(), "enc": enc.hex(), "shared_secret": shared_secret.hex(),
          "key_schedule_context": context.hex(), "secret": secret.hex(), "key": key.hex(),
          "base_nonce": base_nonce.hex(), "exporter_secret": exporter_secret.hex(), "encryptions": [], "exports": []}
    if cipher:  # 5.2
        for seq in range(ENCRYPTIONS):
            aad = b"Count-%d" % seq
            nonce = bytes(a ^ b for a, b in zip(base_nonce, i2osp(seq, NN)))
            v["encryptions"].append({"aad": aad.hex(), "ct": cipher(key).encrypt(nonce, PT, aad).hex(),
                                     "nonce": nonce.hex(), "pt": PT.hex()})
    for exporter_context, length in EXPORTS:  # 5.3
        v["exports"].append({"exporter_context": exporter_context.hex(), "L": length,
                             "exported_value": kdf.labeled_expand(exporter_secret, b"sec", exporter_context, length).hex()})
    return v


def seed(role, mode, kdf_id, aead_id):
    """SHA-384 of a public sentence: 48 bytes, the Nsk of P-384. Nothing else goes in."""
    text = f"hpkewg/hpke issue 104, P-384 test vectors, mode={mode}, kem_id=17, kdf_id={kdf_id}, aead_id={aead_id}, {role}"
    return hashlib.sha384(text.encode("ascii")).digest()


def p384(kdf_ids):
    return [vector(mode, 0x0011, kdf_id, aead_id, seed("ikmR", mode, kdf_id, aead_id), seed("ikmE", mode, kdf_id, aead_id))
            for kdf_id in kdf_ids for aead_id in (1, 2, 3, 0xFFFF) for mode in (0, 1)]


def text(vectors):
    """The form of the file: one line, no spaces, no newline at the end."""
    return json.dumps(vectors, separators=(",", ":")).encode("ascii")


def leaves(value, path=""):
    if isinstance(value, dict):
        for k, x in value.items():
            yield from leaves(x, f"{path}.{k}" if path else k)
    elif isinstance(value, list):
        yield f"{path}#", len(value)
        for i, x in enumerate(value):
            yield from leaves(x, f"{path}[{i}]")
    else:
        yield path, value


def prove(name):
    raw = open(name, "rb").read()
    old = json.loads(raw)
    new = [vector(v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"], bytes.fromhex(v["ikmR"]), bytes.fromhex(v["ikmE"]))
           for v in old]
    fields = different = 0
    for n, (a, b) in enumerate(zip(old, new, strict=True)):
        a, b = dict(leaves(a)), dict(leaves(b))
        for path in a.keys() | b.keys():
            fields += 1
            if a.get(path) != b.get(path):
                different += 1
                print(f"vector {n}: {path} is different")
    same = text(new) == raw
    print(f"{len(old)} vectors, {fields} fields, {different} different, file {'the same byte for byte' if same else 'NOT the same'}")
    return 0 if same and not different and old else 1


def add(name, target):
    raw = open(name, "rb").read()
    old = json.loads(raw)
    if text(old) != raw:
        raise SystemExit("the file has another form than expected")
    if any(v["kem_id"] == 0x0011 for v in old):
        raise SystemExit("the file has P-384 already")
    at = max(i for i, v in enumerate(old) if v["kem_id"] == 0x0010) + 1
    new = text(old[:at] + p384((1, 3)) + old[at:])
    head = len(text(old[:at])) - 1
    if new[:head] != raw[:head] or new[-(len(raw) - head):] != raw[head:]:
        raise SystemExit("something else would change")
    open(target, "wb").write(new)
    print(f"16 added after entry {at}, {len(new) - len(raw)} bytes inserted, nothing else changed")
    return 0


def main(args):
    match args:
        case ["prove", name]:
            return prove(name)
        case ["make", folder]:
            for name, kdf_ids in (("p384.json", (1, 3)), ("p384-sha384.json", (2,))):
                vectors = p384(kdf_ids)
                open(f"{folder}/{name}", "wb").write(text(vectors))
                print(f"{name}: {len(vectors)} vectors")
            return 0
        case ["add", name, target]:
            return add(name, target)
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
