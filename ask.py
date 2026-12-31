"""ask.py: asks one TLS server on this machine twice, once with OpenSSL (the truth), once with nuclei (the two templates)."""
import json, os, re, subprocess

OPENSSL = os.environ.get("OPENSSL", "openssl")
NUCLEI = os.environ.get("NUCLEI", "nuclei")
CURVE, DH = "tls-deprecated-elliptic-curve", "tls-deprecated-dh-dsa"

# the seven curves of the template: name in the template -> (name for s_client, how s_client prints it, TLS versions in which OpenSSL offers it, number in TLS 1.2)
CURVES = {
    "X25519": ("X25519", "Peer Temp Key: X25519,", ("1.2", "1.3"), "001d"),
    "P-256": ("P-256", "Peer Temp Key: ECDH, prime256v1,", ("1.2", "1.3"), "0017"),
    "P-224": ("P-224", "Peer Temp Key: ECDH, secp224r1,", ("1.2",), "0015"),
    "P-192": ("P-192", "Peer Temp Key: ECDH, prime192v1,", ("1.2",), "0013"),
    "secp256k1": ("secp256k1", "Peer Temp Key: ECDH, secp256k1,", ("1.2",), "0016"),
    "brainpoolP256r1": ("brainpoolP256r1", "Peer Temp Key: ECDH, brainpoolP256r1,", ("1.2",), "001a"),
    "brainpoolP256r1tls13": ("brainpoolP256r1tls13", "Negotiated TLS1.3 group: brainpoolP256r1tls13", ("1.3",), None),
}
MLKEM = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024")
CERT_KEYS = {"prime256v1": "ECDSA-P-256", "secp224r1": "ECDSA-P-224", "prime192v1": "ECDSA-P-192",
             "secp256k1": "ECDSA-secp256k1", "brainpoolP256r1": "ECDSA-brainpoolP256r1"}
ECDSA = "ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ECDSA+SHA1"


def run(args, stdin=b"", timeout=40):
    env = dict(os.environ, OPENSSL_CONF=os.path.abspath("empty.cnf"),         # no security level or minimum version of this machine
               NUCLEI_USER_CERTIFICATE=os.path.abspath("sign/cert.pem"), NUCLEI_USER_PRIVATE_KEY=os.path.abspath("sign/key.pem"))
    p = subprocess.run(args, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=env)
    return p.stdout.decode("utf-8", "replace")


def ask_once(port, sni, version, *more):
    a = [OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % port, "-tls" + version.replace(".", "_")]
    a += ["-servername", sni] if sni else ["-noservername"]
    a += ["-cert", "certs/client.crt", "-key", "certs/client.key"]          # only used when the server asks for one
    return run(a + list(more)).replace("\r", "")


def finished(out):
    """Only the server's own Finished message proves a handshake. "CONNECTED" means nothing, and after a ServerHello s_client prints "Cipher is NAME" even when the handshake fails later."""
    return bool(re.search(r"<<< [^\n]*, Finished\n", out))


def s_client(port, sni, version, *more):
    """One handshake. Returns the output, or "" when it was not finished."""
    out = ask_once(port, sni, version, "-msg", *more)
    return out if finished(out) else ""


def message(out, name):
    """The first message of this name that the server sent, as s_client -msg prints it."""
    m = re.search(r"<<< [^\n]*, %s\n((?:    [0-9a-f ]+\n)+)" % name, out)
    return bytes.fromhex(re.sub(r"\s", "", m.group(1))) if m else b""


def accepts(port, sni, version, name):
    """Does the server use this curve? Asked with the curve alone, and in TLS 1.2 also with other curves behind it, because many servers use an ECDSA
    certificate only when the client offers the certificate's own curve too. In TLS 1.2 the server's ServerKeyExchange decides: it names the curve that the
    server took. (s_client itself ends a handshake whose certificate has a curve that it did not offer. That is not a refusal by the server.)"""
    group, shown, _, number = CURVES[name]
    for behind in ([""] if version == "1.3" else ["", ":" + ":".join(g for g in ("P-256", "P-384", "P-521") if g != group)]):
        out = ask_once(port, sni, version, "-msg", "-groups", group + behind, "-cipher", "ECDHE:!aNULL:@SECLEVEL=0")
        if version == "1.2":
            m = message(out, "ServerKeyExchange")
            if m[4:5] == b"\x03" and m[5:7].hex() == number:
                return True
        elif shown in out and finished(out):
            return True
    return False


def certificate_key(out):
    pem = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S)
    if not pem:
        return None
    pub = run([OPENSSL, "x509", "-noout", "-pubkey"], pem.group(0).encode())
    text = run([OPENSSL, "pkey", "-pubin", "-noout", "-text"], pub.encode())
    if "ED25519" in text:
        return "Ed25519"
    m = re.search(r"ASN1 OID: (\S+)", text)
    if m:
        return CERT_KEYS.get(m.group(1), "other: " + m.group(1))
    return "other: " + text.strip().splitlines()[0]


def rfc5114():
    """The three primes, as OpenSSL knows them."""
    r = {}
    for n, ike in ((1, 22), (2, 23), (3, 24)):
        pem = run([OPENSSL, "genpkey", "-genparam", "-algorithm", "DHX", "-pkeyopt", "dh_rfc5114:%d" % n])
        first = re.search(r"INTEGER +:([0-9A-F]+)", run([OPENSSL, "asn1parse"], pem.encode()))
        r[int(first.group(1), 16)] = "IKE-group-%d" % ike
    return r


def dh_prime(out):
    raw = message(out, "ServerKeyExchange")
    return int.from_bytes(raw[6:6 + int.from_bytes(raw[4:6], "big")], "big")


def safe_prime(p):
    """(p-1)/2 is a prime too, says "openssl prime"."""
    return "is prime" in run([OPENSSL, "prime", str((p - 1) // 2)])


def cookie(port, sni):
    """Is there a cookie (extension 44) in the HelloRetryRequest? The client sends a key share for a group that hardly anybody has, so that one comes."""
    out = s_client(port, sni, "1.3", "-msg", "-groups", "brainpoolP512r1tls13:X25519:P-256:P-384")
    raw = message(out, "ServerHello")
    if raw[6:38].hex() != "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c":
        return False
    pos = 39 + raw[38] + 3 + 2
    while pos + 4 <= len(raw):
        if raw[pos:pos + 2] == b"\x00\x2c":
            return True
        pos += 4 + int.from_bytes(raw[pos + 2:pos + 4], "big")
    return False


def hello_first(port, sni):
    """Does a TLS 1.3 server send its ServerHello to a client that takes nothing but Ed448 certificates, and stop only after it?"""
    out = ask_once(port, sni, "1.3", "-msg", "-sigalgs", "ed448")
    hellos = re.findall(r"<<< [^\n]*, ServerHello\n((?:    [0-9a-f ]+\n)+)", out)
    real = [h for h in hellos if bytes.fromhex(re.sub(r"\s", "", h))[6:38].hex() != "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"]
    return bool(real) and not finished(out)


def truth(port, sni):
    """What the server really does: {"TLS 1.2": {...}, "TLS 1.3": {...}}, in the words of the templates."""
    alive = [v for v in ("1.2", "1.3") if s_client(port, sni, v, "-cipher", "ALL:!aNULL:@SECLEVEL=0")]
    curve = {"1.2": set(), "1.3": set()}
    for name in CURVES:
        curve_versions = CURVES[name][2]
        for v in curve_versions:
            if accepts(port, sni, v, name):
                curve[v].add("key-exchange:" + name)
    for v in alive:
        for sigalgs in (ECDSA, "ed25519"):
            more = ["-sigalgs", sigalgs, "-showcerts", "-cipher", "ECDHE+aECDSA:@SECLEVEL=0"]
            key = certificate_key(s_client(port, sni, v, *more))
            if key and not key.startswith("other"):
                curve[v].add("certificate:" + key)
    dh = {"1.2": set(), "1.3": set()}
    seen = []
    known = rfc5114()
    for auth in ("aDSS", "aRSA"):
        out = s_client(port, sni, "1.2", "-msg", "-cipher", "kDHE+%s:@SECLEVEL=0" % auth)
        if not out:
            continue
        if auth == "aDSS":
            dh["1.2"].add("DSA-certificate")
        p = dh_prime(out)
        safe = safe_prime(p)
        seen.append("%s %s-bit%s" % (known.get(p, "DHE"), p.bit_length(), "" if safe or p in known else ", not a safe prime"))
        if p in known:
            dh["1.2"].add("DH-group:%s(%d-bit)" % (known[p], p.bit_length()))
        elif p.bit_length() < 2048:
            dh["1.2"].add("DH-group:%d-bit" % p.bit_length())
        elif not safe:
            dh["1.2"].add("DH-group:%d-bit(not-a-safe-prime)" % p.bit_length())
    mlkem = [g for g in MLKEM if s_client(port, sni, "1.3", "-groups", g)]
    return {"versions": alive, CURVE: curve, DH: dh, "dhe": seen, "mlkem": mlkem, "hello_first": "1.3" in alive and hello_first(port, sni)}


def templates(host, port, folder):
    """What the two templates in this folder say. -ms prints a line for "nothing found" too, so a template that did not run is seen as missing."""
    cmd = [NUCLEI, "-t", os.path.join(os.path.abspath(folder), CURVE + ".yaml"), "-t", os.path.join(os.path.abspath(folder), DH + ".yaml"),
           "-u", "%s:%d" % (host, port), "-duc", "-ni", "-nc", "-silent", "-ms", "-jsonl", "-or", "-ot"]
    out = run(cmd, timeout=180)
    said = {}
    for line in out.splitlines():
        if not line.startswith("{"):
            continue
        d = json.loads(line)
        found = said.setdefault(d["template-id"], set())
        if d.get("matcher-status"):
            found.update(d.get("extracted-results") or ["matched without a text"])
            found.update(["matcher:" + d["matcher-name"]] if d.get("matcher-name") else [])
    return said, out
