#!/usr/bin/env python3
"""The ML-DSA branch of Sparkle, tried with its own tools on macOS. README.md says what and why.

Needs, as environment variables: TOOLS (folder with the Release build of the branch), OLD_SPARKLE (the `sparkle` program of
release 2.11.2), OLD_GENERATE_KEYS (its `generate_keys`), OPENSSL (3.5), GO_SIDE (go/main.go, built), VERIFIER (verifier.m, built), WYCHEPROOF (a JSON file),
UNIT_TEST_FILE (Tests/Resources/signed-test-file.txt of the branch).

PLAN holds every case and its expected result before anything runs. The keys are made here, stay in one private folder,
are never printed and are deleted at the end.
"""
import base64, hashlib, http.server, json, os, pathlib, plistlib, pty, re, shutil, subprocess, sys, tempfile, threading, time
import xml.etree.ElementTree as ET

env = os.environ
TOOLS = pathlib.Path(env["TOOLS"])
OPENSSL, GO, VERIFIER = env["OPENSSL"], env["GO_SIDE"], env["VERIFIER"]
OLD_GENERATE_KEYS = pathlib.Path(env["OLD_GENERATE_KEYS"])
SPARKLE = {"branch": TOOLS / "sparkle.app/Contents/MacOS/sparkle", "2.11.2": pathlib.Path(env["OLD_SPARKLE"])}
PORT = 8931
ACCOUNT = "sparkle-mldsa-trial"
NS = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"
# The seed in Tests/SUSignatureVerifierTest.m, line 34, public in the branch:
# https://github.com/sparkle-project/Sparkle/blob/24231d08859c92e5c1b8f1e1ad7335b2cdb23ee0/Tests/SUSignatureVerifierTest.m#L34
UNIT_TEST_SEED = bytes([206, 158, 249, 88, 235, 136, 246, 126, 24, 56, 183, 90, 240, 76, 23, 89,
                        85, 190, 139, 16, 87, 237, 57, 32, 63, 71, 193, 224, 96, 7, 157, 9])
FIXED = "8b747daf7f581d32c9ea82cc8d8123ba502cf7d731dd49bb283ba32b9ee7288f"

# ---------------------------------------------------------------- the plan
PLAN = {}


def plan(name, what, expected):
    assert name not in PLAN
    PLAN[name] = (what, expected)


plan("S01", "public ML-DSA-87 key: generate_keys and OpenSSL, from the exported key file", "same")
plan("S02", "public ML-DSA-87 key: generate_keys and Go, from the exported key file", "same")
plan("S03", "public Ed25519 key: generate_keys and OpenSSL, from the exported key file", "same")
plan("S04", "ML-DSA signature of sign_update, checked by OpenSSL", "accepted")
plan("S05", "ML-DSA signature of sign_update, checked by Go", "accepted")
plan("S06", "the same, one byte of the file changed, OpenSSL", "refused")
plan("S07", "the same, one byte of the file changed, Go", "refused")
plan("S08", "the same, one byte of the signature changed (first, middle, last), OpenSSL", "refused refused refused")
plan("S09", "the same, one byte of the signature changed (first, middle, last), Go", "refused refused refused")
plan("S10", "ML-DSA signature of OpenSSL (its default, hedged), checked by sign_update", "accepted")
plan("S11", "ML-DSA signature of OpenSSL (deterministic), checked by sign_update", "accepted")
plan("S12", "ML-DSA signature of Go, checked by sign_update", "accepted")
plan("S13", "signature of OpenSSL, one byte of the file changed, sign_update", "refused")
plan("S14", "signature of OpenSSL, one byte of the signature changed (first, middle, last), sign_update", "refused refused refused")
plan("S15", "signature of OpenSSL with a context string, sign_update", "refused")
plan("S16", "EdDSA signature of sign_update, checked by OpenSSL, then with one byte of the file changed", "accepted refused")
plan("S17", "EdDSA signature of OpenSSL, checked by sign_update, then with one byte of the file changed", "accepted refused")
plan("S18", "sign_update --verify with the separate signature file beside the archive", "accepted")
plan("S19", "fixed value: deterministic signature with the seed of the unit tests, OpenSSL and Go, SHA-256", f"{FIXED} {FIXED}")
plan("S20", "that signature, checked by sign_update with the public key in an Info.plist", "accepted")
plan("S21", "Wycheproof, mldsa_87_verify_test.json, through the project's verifier",
     "69 accepted, 172 refused (7 of them with a context), 0 different")

APPS = {"old key": (True, False), "new key": (False, True), "both keys": (True, True)}
VERIFY = {  # update                            old key     new key     both keys
    "both signatures good":                    ("accepted", "accepted", "accepted"),
    "old signature wrong":                     ("refused",  "accepted", "refused"),
    "new signature wrong":                     ("accepted", "refused",  "refused"),
    "only the old signature":                  ("accepted", "refused",  "refused"),
    "only the new signature":                  ("refused",  "accepted", "refused"),
    "both signatures good, file changed":      ("refused",  "refused",  "refused"),
}
for i, (update, results) in enumerate(VERIFY.items(), 1):
    for app, result in zip(APPS, results):
        plan(f"V{i}-{app.split()[0]}", f"SUSignatureVerifier: app with {app}, update with {update}", result)

FEED = "1.0: old; 2.0: old+new; 3.0: old+new; 3.0 from 1.0: old; 3.0 from 2.0: old+new"
plan("A01", "generate_appcast, three archives (app 1.0 has the old key only, 2.0 and 3.0 have both): signatures in the feed", FEED)
plan("A02", "all signatures and digests of that feed, checked by OpenSSL", "5 of 5 EdDSA, 3 of 3 ML-DSA, 3 of 3 SHA-512")
plan("A03", "the three separate signature files, checked by sign_update with the app's Info.plist", "3 of 3")
plan("A04", "generate_appcast again, nothing changed: signature files and signatures in the feed", "same")
plan("A05", "generate_appcast -i: ML-DSA signatures in the feed, separate files left, compared with the first run",
     "3 in the feed, 0 files, same signatures")
plan("A06", "generate_appcast without -i again: compared with the first run", "same")
plan("A07", "signed feed (SURequireSignedFeed): sign_update, OpenSSL for EdDSA, OpenSSL for ML-DSA", "accepted accepted accepted")
plan("A08", "signed feed, one byte changed: sign_update", "refused")
plan("A09", "generate_appcast with a key file that has only the old key, app with both keys", "exit 1, no feed")
plan("A10", "generate_appcast with another ML-DSA key than the app has", "exit 0, a warning, 3.0: old")
plan("A11", "generate_appcast --dump, the three archives in a new folder: standard output, the new items, its new files against the folder",
     "JSON only, 1.0 2.0 3.0, same files")
plan("A12", "generate_appcast -i --dump after that: removed files against the folder", "3 removed, all signature files, none left")
plan("A13", "generate_appcast --dump with another ML-DSA key than the app has", "exit 0, JSON only, item 3.0 added, files added: none, 3.0: old")

UPDATES = {  # update                           old key   new key   both keys
    "both signatures good":                    ("3.0",    "3.0",    "3.0"),
    "new signature wrong":                     ("3.0",    "stays",  "stays"),
    "old signature wrong":                     ("stays",  "3.0",    "stays"),
    "only the old signature":                  ("3.0",    "stays",  "stays"),
}
for i, (update, results) in enumerate(UPDATES.items(), 1):
    for app, result in zip(APPS, results):
        plan(f"U{i}-{app.split()[0]}", f"real update with the feed of generate_appcast: app with {app}, {update}", result)
    plan(f"U{i}-2.11.2", f"the same with the updater of release 2.11.2: app with old key, {update}", results[0])
plan("U5-old", "real update through a delta: app 1.0 with old key", "3.0 with Trial3.0-1.0.delta")
plan("U5-both", "real update through a delta: app 2.0 with both keys", "3.0 with Trial3.0-2.0.delta")
plan("U5-2.11.2", "the same with the updater of release 2.11.2: app 1.0 with old key", "3.0 with Trial3.0-1.0.delta")
plan("U6", "real update: app with both keys that sets SUVerifyUpdateBeforeExtraction to false", "stays, the error names SUVerifyUpdateBeforeExtraction")
plan("U7", "real update: app with both keys and a signed feed that sets SURequireFeedBundleIdentifier to false", "stays, the error names SURequireFeedBundleIdentifier")

ALL_READ, ALL_REFUSE = "read by 3 of 3 tools", "refused by 3 of 3 tools"
plan("K01", "key file: Ed25519 + ML-DSA-87 as OpenSSL writes them by default (seed and expanded key)", ALL_REFUSE)
plan("K02", "key file: the same, expanded key only (priv-only)", ALL_REFUSE)
plan("K03", "key file: the same, seed only (seed-only)", ALL_READ)
plan("K04", "key file: other OpenSSL forms: bare-seed, bare-priv, oqskeypair", " | ".join([ALL_REFUSE] * 3))
plan("K05", "key file: seed only, ML-DSA block first", ALL_READ)
plan("K06", "key file: seed only, written by Go", ALL_READ)
plan("K07", "key file: only the ML-DSA key, no Ed25519 key", ALL_REFUSE)
plan("K08", "key file: only the Ed25519 key of OpenSSL (PEM)", ALL_REFUSE)
plan("K09", "message of generate_keys for all refused files", "ERROR: Failed to decode the EdDSA and ML-DSA private keys from private-key-file.")
plan("K10", "message of sign_update and generate_appcast for all refused files", "ERROR! Failed to decode the EdDSA and ML-DSA private keys")
plan("K11", "K03 imported and exported again by generate_keys, compared with the file of OpenSSL", "same bytes")
plan("K12", "the file of K01 read by crypto/x509 of Go", "refused, names the seed-only command")

plan("M01", "key of release 2.11.2 (exported by its generate_keys), imported by the branch: public EdDSA key", "same")
plan("M02", "generate_keys on that account without a terminal", "exit 0, a note, no ML-DSA key")
plan("M03", "generate_keys on that account in a terminal, answers y and a new account name", "same EdDSA key, an ML-DSA key beside it")
plan("M04", "the old account afterwards", "EdDSA key only, same")
plan("M05", "file signed with the pair, EdDSA signature checked by OpenSSL with the old public key, ML-DSA with the new one", "accepted accepted")

# ---------------------------------------------------------------- helpers
measured = {}
os.umask(0o077)
work = pathlib.Path(tempfile.mkdtemp(prefix="sparkle-mldsa-"))
(work / "tmp").mkdir()


def case(name, measure):
    what, expected = PLAN[name]
    assert name not in measured
    try:
        value = measure()
    except Exception as error:
        value = f"stopped: {type(error).__name__}: {clean(str(error))}"
    measured[name] = value
    if value == expected:
        print(f"CASE ok   {name}: {what}: {value}", flush=True)
    elif re.search("refuse|stays", expected):
        print(f"CASE DIFF {name}: {what}: not as planned", flush=True)
    else:
        print(f"CASE DIFF {name}: {what}: {value} (expected: {expected})", flush=True)


def detail(name, text):
    if measured[name] == PLAN[name][1] or not re.search("refuse|stays", PLAN[name][1]):
        print("  " + text, flush=True)


def clean(text):
    """One line for the log: no long base64, no paths."""
    text = re.sub(r"[A-Za-z0-9+/=]{45,}", "(base64)", text.replace(str(work), "").replace(str(TOOLS), ""))
    return " / ".join(line.strip() for line in text.splitlines() if line.strip())[:420]


def run(*args, stdin=None, timeout=120):
    try:
        p = subprocess.run([str(a) for a in args], input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        return "timeout", (e.stdout or b"").decode("utf-8", "replace")


def must(*args, **kw):
    code, text = run(*args, **kw)
    if code != 0:
        raise RuntimeError(f"{pathlib.Path(str(args[0])).name} {args[1]}: exit {code}: {clean(text)}")
    return text


def verdict(result, yes, no):
    code, text = result
    if code == 0 and (yes is None or yes in text):
        return "accepted"
    if code != 0 and no in text:
        return "refused"
    return f"exit {code}: {clean(text)}"


def b64(data):
    return base64.b64encode(data).decode()


def flip(data, position):
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


def places(data):
    return (0, len(data) // 2, len(data) - 1)


def write(name, data):
    path = work / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    return path


def pem(der):
    body = b64(der)
    return "-----BEGIN PRIVATE KEY-----\n" + "".join(body[i:i + 64] + "\n" for i in range(0, len(body), 64)) + "-----END PRIVATE KEY-----\n"


def blocks(path):
    return re.findall(r"-----BEGIN [^-]+-----\n.*?-----END [^-]+-----\n", path.read_text(), re.S)


class Outside:
    """What OpenSSL and Go say about one pair of public keys."""

    def __init__(self, name, ed_key, ml_key):
        self.ed = write(f"{name}-ed.der", bytes.fromhex("302a300506032b6570032100") + ed_key)
        self.ml = write(f"{name}-ml.der", bytes.fromhex("30820a32300b0609608648016503040313") + bytes.fromhex("03820a2100") + ml_key)
        self.go = write(f"{name}-ml.b64", b64(ml_key))

    def _openssl(self, key, file, signature):
        s = write("tmp/signature", signature)
        return verdict(run(OPENSSL, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key, "-rawin", "-in", file, "-sigfile", s),
                       "Signature Verified Successfully", "Signature Verification Failure")

    def openssl_ed(self, file, signature):
        return self._openssl(self.ed, file, signature)

    def openssl_ml(self, file, signature):
        return self._openssl(self.ml, file, signature)

    def go_ml(self, file, signature):
        return verdict(run(GO, "verify", self.go, file, write("tmp/signature.b64", b64(signature))), "accepted", "mldsa: invalid signature")


def sign_update_verify(key_option, file, signature=None):
    extra = [] if signature is None else [b64(signature)]
    return verdict(run(TOOLS / "sign_update", "--verify", *key_option, file, *extra), None, "failed to pass signing verification")


def openssl_sign(key, file, *options):
    out = work / "tmp/made-by-openssl"
    must(OPENSSL, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", file, "-out", out, *options)
    return out.read_bytes()


def openssl_public(key):
    out = work / "tmp/public.der"
    must(OPENSSL, "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", out)
    return out.read_bytes()


# ---------------------------------------------------------------- S: signatures, both directions
def signatures():
    must(TOOLS / "generate_keys", "--account", ACCOUNT)
    dump = json.loads(must(TOOLS / "generate_keys", "--account", ACCOUNT, "--dump"))
    ed_key, ml_key = (base64.b64decode(dump[k]) for k in ("SUPublicEDKey", "SUPublicMLDSAKey"))
    key_file = work / "trial.key"
    must(TOOLS / "generate_keys", "--account", ACCOUNT, "-x", key_file)
    ed_pem, ml_pem = (write(f"trial-{n}.pem", b) for n, b in zip(("ed", "ml"), blocks(key_file)))
    print(f"  the exported file has {len(blocks(key_file))} blocks; public keys: {len(ed_key)} and {len(ml_key)} bytes")

    case("S01", lambda: "same" if openssl_public(ml_pem)[-2592:] == ml_key else "different")
    case("S02", lambda: "same" if base64.b64decode(must(GO, "public", key_file)) == ml_key else "different")
    case("S03", lambda: "same" if openssl_public(ed_pem)[-32:] == ed_key else "different")

    out = Outside("trial", ed_key, ml_key)
    data = os.urandom(200_000)
    file, wrong = write("update.zip", data), write("changed/update.zip", flip(data, 100_000))
    attributes = must(TOOLS / "sign_update", "--key-file", key_file, file)
    print("  sign_update writes:", clean(attributes))
    ed_signature = base64.b64decode(re.search(r'edSignature="([^"]+)"', attributes)[1])
    signature = base64.b64decode((work / "update.zip.mlDsaSignature").read_text())

    case("S04", lambda: out.openssl_ml(file, signature))
    case("S05", lambda: out.go_ml(file, signature))
    case("S06", lambda: out.openssl_ml(wrong, signature))
    case("S07", lambda: out.go_ml(wrong, signature))
    case("S08", lambda: " ".join(out.openssl_ml(file, flip(signature, p)) for p in places(signature)))
    case("S09", lambda: " ".join(out.go_ml(file, flip(signature, p)) for p in places(signature)))

    mine = ["--key-file", key_file]
    from_openssl = openssl_sign(ml_pem, file)
    case("S10", lambda: sign_update_verify(mine, file, from_openssl))
    case("S11", lambda: sign_update_verify(mine, file, openssl_sign(ml_pem, file, "-pkeyopt", "deterministic:1")))
    case("S12", lambda: sign_update_verify(mine, file, base64.b64decode(must(GO, "sign", key_file, file))))
    case("S13", lambda: sign_update_verify(mine, wrong, from_openssl))
    case("S14", lambda: " ".join(sign_update_verify(mine, file, flip(from_openssl, p)) for p in places(from_openssl)))
    case("S15", lambda: sign_update_verify(mine, file, openssl_sign(ml_pem, file, "-pkeyopt", "context-string:Sparkle")))
    case("S16", lambda: " ".join(out.openssl_ed(f, ed_signature) for f in (file, wrong)))
    ed_openssl = openssl_sign(ed_pem, file)
    case("S17", lambda: " ".join(sign_update_verify(mine, f, ed_openssl) for f in (file, wrong)))
    case("S18", lambda: sign_update_verify(mine, file))

    unit_key = write("unit.pem", pem(bytes.fromhex("3034020100300b060960864801650304031304228020") + UNIT_TEST_SEED))
    unit_file = pathlib.Path(env["UNIT_TEST_FILE"])
    fixed = openssl_sign(unit_key, unit_file, "-pkeyopt", "deterministic:1")
    fixed_go = base64.b64decode(must(GO, "sign-deterministic", unit_key, unit_file))
    case("S19", lambda: " ".join(hashlib.sha256(s).hexdigest() for s in (fixed, fixed_go)))
    plist = write("unit/Info.plist", plistlib.dumps({"SUPublicMLDSAKey": b64(openssl_public(unit_key)[-2592:])}))
    # a copy without the ending .txt, which sign_update takes for release notes
    case("S20", lambda: sign_update_verify(["--bundle", plist], write("unit/file.bin", unit_file.read_bytes()), fixed))
    case("S21", lambda: clean(run(VERIFIER, "--wycheproof", env["WYCHEPROOF"])[1]))

    verifier(file, wrong, ed_key, ml_key, ed_signature, signature, from_openssl)
    return key_file, ed_key, ml_key, out


# ---------------------------------------------------------------- V: the project's verifier, three kinds of apps
def verifier(file, wrong, ed_key, ml_key, ed_signature, signature, from_openssl):
    ed, ml = write("v/ed.key", b64(ed_key)), write("v/ml.key", b64(ml_key))
    good_ed, bad_ed = write("v/ed.good", b64(ed_signature)), write("v/ed.wrong", b64(flip(ed_signature, 20)))
    good_ml, bad_ml = write("v/ml.good", b64(signature)), write("v/ml.wrong", b64(flip(signature, 2000)))
    updates = [(file, good_ed, good_ml), (file, bad_ed, good_ml), (file, good_ed, bad_ml), (file, good_ed, "-"), (file, "-", good_ml),
               (wrong, good_ed, good_ml)]
    for i, (f, e, m) in enumerate(updates, 1):
        for app, (has_old, has_new) in APPS.items():
            code, text = run(VERIFIER, f, ed if has_old else "-", ml if has_new else "-", e, m)
            case(f"V{i}-{app.split()[0]}", lambda: {0: "accepted", 1: "refused"}.get(code, f"exit {code}: {clean(text)}"))
            if code == 1:
                detail(f"V{i}-{app.split()[0]}", "message: " + clean(text))
    code, text = run(VERIFIER, file, ed, ml, good_ed, write("v/ml.openssl", b64(from_openssl)))
    print("  both keys, new signature made by OpenSSL:", clean(text))


# ---------------------------------------------------------------- apps and feeds
program = None
ballast = os.urandom(400_000)  # the same in every version, so that a delta update is small


def app(folder, version, ed_key=None, ml_key=None, **more):
    """A throw-away app, signed ad hoc like the project's own builds."""
    global program
    if program is None:
        source = write("app.c", "int main(void) { return 0; }\n")
        program = work / "app-program"
        both = ("-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=12.0")
        if run("clang", *both, "-o", program, source)[0] != 0:
            must("clang", "-o", program, source)
    bundle = work / folder / "Trial.app"
    (bundle / "Contents/MacOS").mkdir(parents=True)
    (bundle / "Contents/Resources").mkdir()
    shutil.copy2(program, bundle / "Contents/MacOS/Trial")
    (bundle / "Contents/Resources/ballast").write_bytes(ballast)
    (bundle / "Contents/Resources/version.txt").write_text(version)
    info = {"CFBundleIdentifier": "org.example.sparkle-mldsa-trial", "CFBundleExecutable": "Trial", "CFBundleName": "Trial",
            "CFBundlePackageType": "APPL", "CFBundleVersion": version, "CFBundleShortVersionString": version,
            "LSMinimumSystemVersion": "12.0", "SUFeedURL": f"http://127.0.0.1:{PORT}/appcast.xml", **more}
    if ed_key:
        info["SUPublicEDKey"] = b64(ed_key)
    if ml_key:
        info["SUPublicMLDSAKey"] = b64(ml_key)
    (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    must("codesign", "--force", "--sign", "-", bundle)
    must("chmod", "-R", "u+rwX,go+rX", bundle)
    return bundle


def archive(bundle, folder):
    version = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())["CFBundleVersion"]
    target = work / folder / f"Trial {version}.zip"
    target.parent.mkdir(parents=True, exist_ok=True)
    must("ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", bundle, target)
    return target


def generate_appcast(folder, key_file, *options):
    return run(TOOLS / "generate_appcast", "--key-file", key_file, *options, work / folder, timeout=300)


def dump_of(folder, key_file, *options):
    """generate_appcast --dump: exit code, its JSON (None if standard output holds anything else), its messages."""
    p = subprocess.run([str(a) for a in (TOOLS / "generate_appcast", "--key-file", key_file, "--dump", *options, work / folder)], capture_output=True, timeout=300)
    print(f"  generate_appcast --dump {' '.join(options)}: exit {p.returncode}: {clean(p.stderr.decode('utf-8', 'replace'))}")
    print("  standard output: " + clean(p.stdout.decode("utf-8", "replace")))
    try:
        return p.returncode, json.loads(p.stdout)
    except ValueError:
        return p.returncode, None


def changed(found, what):
    return sorted(f["path"] for a in found["appcasts"] for f in a["files"][what])


def enclosures(feed):
    """[(label, file name, attributes)] of a feed, archives first."""
    found = []
    for item in ET.parse(feed).getroot().iter("item"):
        version = item.findtext(NS + "version") or item.find("enclosure").get(NS + "version")
        main = item.find("enclosure")
        found.append((version, main))
        for delta in item.iterfind(f"{NS}deltas/enclosure"):
            found.append((f"{version} from {delta.get(NS + 'deltaFrom')}", delta))
    found.sort(key=lambda e: (" from " in e[0], e[0]))
    return [(label, urllib_name(e.get("url")), {k.replace(NS, ""): v for k, v in e.attrib.items()}) for label, e in found]


def urllib_name(url):
    from urllib.parse import unquote
    return unquote(url.rsplit("/", 1)[1])


def kinds(folder):
    parts = []
    for label, _, a in enclosures(work / folder / "appcast.xml"):
        new = "mlDsaSignature" in a or ("mlDsaSignatureURL" in a and "sha512Digest" in a)
        parts.append(f"{label}: " + "+".join(n for n, there in (("old", "edSignature" in a), ("new", new)) if there))
    return "; ".join(parts)


def appcasts(key_file, ed_key, ml_key, out):
    archive(app("apps/1.0", "1.0", ed_key), "feed")
    both = app("apps/2.0", "2.0", ed_key, ml_key)
    archive(both, "feed")
    archive(app("apps/3.0", "3.0", ed_key, ml_key), "feed")
    feed = work / "feed"
    code, text = generate_appcast("feed", key_file)
    print(f"  generate_appcast: exit {code}: {clean(text)}")
    case("A01", lambda: kinds("feed"))

    ed = ml = digest = eds = mls = digests = by_tool = 0
    for _, name, a in enclosures(feed / "appcast.xml"):
        if "edSignature" in a:
            eds += 1
            ed += out.openssl_ed(feed / name, base64.b64decode(a["edSignature"])) == "accepted"
        if "mlDsaSignatureURL" in a:
            mls += 1
            ml += out.openssl_ml(feed / name, base64.b64decode((feed / urllib_name("/" + a["mlDsaSignatureURL"])).read_text())) == "accepted"
            by_tool += sign_update_verify(["--bundle", both], feed / name) == "accepted"
        if "sha512Digest" in a:
            digests += 1
            digest += must(OPENSSL, "dgst", "-sha512", "-r", feed / name).split()[0] == base64.b64decode(a["sha512Digest"]).hex()
    case("A02", lambda: f"{ed} of {eds} EdDSA, {ml} of {mls} ML-DSA, {digest} of {digests} SHA-512")
    case("A03", lambda: f"{by_tool} of {mls}")

    def content():
        return {p.name: p.read_bytes() for p in sorted(feed.iterdir()) if p.is_file()}

    def compare(now, then):
        entries_now = enclosures(write("tmp/now.xml", now["appcast.xml"]))
        names = [n for n in sorted(set(now) | set(then)) if n != "appcast.xml" and now.get(n) != then.get(n)]
        if entries_now != enclosures(write("tmp/then.xml", then["appcast.xml"])):
            names.append("entries of appcast.xml")
        print(f"  the feed file itself: {'same' if now['appcast.xml'] == then['appcast.xml'] else 'other'} bytes")
        return "different: " + ", ".join(names) if names else "same"

    first = content()
    generate_appcast("feed", key_file)
    second = content()
    case("A04", lambda: compare(second, first))
    code, text = generate_appcast("feed", key_file, "-i")
    print(f"  generate_appcast -i: exit {code}: {clean(text)}")
    inline = {name: a["mlDsaSignature"] for _, name, a in enclosures(feed / "appcast.xml") if "mlDsaSignature" in a}
    left = [n for n in content() if n.endswith(".mlDsaSignature")]
    before = {n[: -len(".mlDsaSignature")]: d.decode().strip() for n, d in first.items() if n.endswith(".mlDsaSignature")}
    case("A05", lambda: f"{len(inline)} in the feed, {len(left)} files, {'same' if inline == before else 'other'} signatures")
    generate_appcast("feed", key_file)
    again = content()
    case("A06", lambda: compare(again, first))

    signed_app = app("apps/signed", "3.0", ed_key, ml_key, SURequireSignedFeed=True)
    archive(signed_app, "signed")
    code, text = generate_appcast("signed", key_file)
    print(f"  signed feed: exit {code}: {clean(text)}")
    signed = (work / "signed/appcast.xml").read_bytes()
    block = signed.rpartition(b"<!-- sparkle-signatures:\n")[2]
    values = dict(line.split(": ", 1) for line in block.decode().splitlines() if ": " in line)
    body_file = write("signed-body", signed[: int(values["length"])])
    case("A07", lambda: " ".join((sign_update_verify(["--bundle", signed_app], work / "signed/appcast.xml"),
                          out.openssl_ed(body_file, base64.b64decode(values["edSignature"])),
                          out.openssl_ml(body_file, base64.b64decode(values["mlDsaSignature"])))))
    case("A08", lambda: sign_update_verify(["--bundle", signed_app], write("signed-changed/appcast.xml", flip(signed, 200))))

    old_only = write("old-only.key", b64(base64.b64decode("".join(blocks(key_file)[0].splitlines()[1:-1]))[-32:]))
    archive(work / "apps/3.0/Trial.app", "a09")
    code, text = generate_appcast("a09", old_only)
    print("  message:", clean(text))
    case("A09", lambda: f"exit {code}, {'a feed' if (work / 'a09/appcast.xml').exists() else 'no feed'}")
    other = work / "other-ml.pem"
    must(OPENSSL, "genpkey", "-algorithm", "ML-DSA-87", "-provparam", "ml-dsa.output_formats=seed-only", "-out", other)
    archive(work / "apps/3.0/Trial.app", "a10")
    code, text = generate_appcast("a10", write("other.key", blocks(key_file)[0] + other.read_text()))
    print("  message:", clean(text))
    case("A10", lambda: f"exit {code}, {'a warning' if 'Warning: SUPublicMLDSAKey' in text else 'no warning'}, {kinds('a10')}")

    for version in ("1.0", "2.0", "3.0"):
        archive(work / f"apps/{version}/Trial.app", "dump")
    dump_folder = work / "dump"
    before = {p.name for p in dump_folder.iterdir()}
    code, found = dump_of("dump", key_file)
    there = sorted(p.name for p in dump_folder.iterdir() if p.is_file() and p.name not in before and p.name != "appcast.xml")
    case("A11", lambda: f"{'JSON only' if found else 'not JSON'}, {' '.join(sorted(v for a in found['appcasts'] for v in a['items']['added']))}, "
                        + ("same files" if changed(found, "added") == there else f"in the JSON {changed(found, 'added')}, in the folder {there}"))
    code, found = dump_of("dump", key_file, "-i")
    gone = [n for n in there if not (dump_folder / n).exists()]
    left = [p.name for p in dump_folder.iterdir() if p.name.endswith(".mlDsaSignature")]
    case("A12", lambda: f"{len(changed(found, 'removed'))} removed, "
                        + ("all signature files" if changed(found, "removed") == gone and all(n.endswith(".mlDsaSignature") for n in gone) else f"gone from the folder: {gone}")
                        + f", {len(left) or 'none'} left")
    archive(work / "apps/3.0/Trial.app", "a13")
    code, found = dump_of("a13", work / "other.key")
    case("A13", lambda: f"exit {code}, {'JSON only' if found else 'not JSON'}, item {' '.join(v for a in found['appcasts'] for v in a['items']['added'])} added, "
                        f"files added: {' '.join(changed(found, 'added')) or 'none'}, {kinds('a13')}")


# ---------------------------------------------------------------- U: real updates with the project's updater
served = {"folder": None, "asked": []}


class Handler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        name = urllib_name("/" + path.split("?")[0].rsplit("/", 1)[1]) or "nothing"
        served["asked"].append(name)
        return str(served["folder"] / name)

    def log_message(self, *args):
        pass


def damaged(update):
    """A copy of the feed folder with one thing changed."""
    folder = work / ("feed " + update)
    shutil.copytree(work / "feed", folder, ignore=shutil.ignore_patterns("old_updates"))
    feed = folder / "appcast.xml"
    xml = feed.read_text()
    if update == "new signature wrong":
        for f in folder.glob("*.mlDsaSignature"):
            f.write_text(b64(flip(base64.b64decode(f.read_text()), 2000)))
    elif update == "old signature wrong":
        xml = re.sub(r'(sparkle:edSignature=")([^"]+)', lambda m: m[1] + b64(flip(base64.b64decode(m[2]), 20)), xml)
    elif update == "only the old signature":
        xml = re.sub(r' sparkle:(mlDsaSignatureURL|sha512Digest)="[^"]*"', "", xml)
    feed.write_text(xml)
    return folder


def version_of(bundle):
    try:
        return plistlib.loads((bundle / "Contents/Info.plist").read_bytes())["CFBundleVersion"]
    except Exception:
        return "?"


def updates(ed_key, ml_key):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # These three versions are not in the feed, so there is no delta for them and the whole archive is used.
    start = {"old key": app("apps/old-only", "1.4", ed_key), "new key": app("apps/new-only", "1.5", None, ml_key),
             "both keys": app("apps/both", "1.6", ed_key, ml_key)}
    timeouts = 0

    def update_one(name, bundle, tool):
        nonlocal timeouts
        installed = work / "installed" / name / "Trial.app"
        installed.parent.mkdir(parents=True)
        must("ditto", bundle, installed)
        before = version_of(installed)
        served["asked"] = []
        code, text = run(SPARKLE[tool], "--check-immediately", "--verbose", "--user-agent-name", "trial", installed, timeout=90)
        for _ in range(20):
            if code != 0 or version_of(installed) != before:
                break
            time.sleep(1)
        after = version_of(installed)
        served["text"] = text
        timeouts += code == "timeout"
        if timeouts == 3:
            raise RuntimeError("three timeouts")
        story = f"{before} -> {after}, exit {code}; loaded: {', '.join(served['asked'])}; last words: {clean(text)[-260:]}"
        if after == before:
            return ("stays" if code not in (0, "timeout") else f"no change, exit {code}"), story
        return (after if code == 0 else f"{after}, exit {code}"), story

    for i, update in enumerate(UPDATES, 1):
        served["folder"] = damaged(update)
        for name, kind, tool in [(f"U{i}-{a.split()[0]}", a, "branch") for a in APPS] + [(f"U{i}-2.11.2", "old key", "2.11.2")]:
            result, story = update_one(name, start[kind], tool)
            case(name, lambda: result)
            detail(name, story)
    served["folder"] = work / "feed"
    for name, version, tool in (("U5-old", "1.0", "branch"), ("U5-both", "2.0", "branch"), ("U5-2.11.2", "1.0", "2.11.2")):
        result, story = update_one(name, work / f"apps/{version}/Trial.app", tool)
        case(name, lambda: f"{result} with " + ", ".join(n for n in served["asked"] if n.endswith((".zip", ".delta"))))
        detail(name, story)
    for name, version, off in (("U6", "1.7", {"SUVerifyUpdateBeforeExtraction": False}),
                               ("U7", "1.8", {"SURequireSignedFeed": True, "SURequireFeedBundleIdentifier": False})):
        setting = list(off)[-1]
        result, story = update_one(name, app(f"apps/{name}", version, ed_key, ml_key, **off), "branch")
        case(name, lambda: f"{result}, " + (f"the error names {setting}" if f"{setting} cannot be disabled" in served["text"] else "no such error"))
        detail(name, story)
    server.shutdown()


# ---------------------------------------------------------------- K: key files
def key_files():
    ed, both = work / "k/ed.pem", work / "k/both.pem"
    ed.parent.mkdir()
    must(OPENSSL, "genpkey", "-algorithm", "ED25519", "-out", ed)
    must(OPENSSL, "genpkey", "-algorithm", "ML-DSA-87", "-out", both)
    forms = {"seed-priv": both.read_text()}
    for form in ("priv-only", "seed-only", "bare-seed", "bare-priv", "oqskeypair"):
        target = work / f"k/{form}.pem"
        must(OPENSSL, "pkey", "-in", both, "-provparam", f"ml-dsa.output_formats={form}", "-out", target)
        forms[form] = target.read_text()
    must(GO, "write", work / "k/seed-only.pem", work / "k/go.pem")
    forms["go"] = (work / "k/go.pem").read_text()
    print("  DER sizes:", ", ".join(f"{n} {len(base64.b64decode(''.join(t.splitlines()[1:-1])))}" for n, t in forms.items()))
    e = ed.read_text()
    ed_key, ml_key = openssl_public(ed)[-32:], openssl_public(both)[-2592:]
    app_file = archive(app("apps/k", "1.0", ed_key, ml_key), "k-feed")
    file = write("k/update.zip", b"Hello World!\n")
    said = {"generate_keys": set(), "sign_update": set(), "generate_appcast": set()}

    def three(name, content):
        key = write(f"k/{name}.key", content)
        for left in list(app_file.parent.glob("appcast.xml")) + list(app_file.parent.glob("*.mlDsaSignature")):
            left.unlink()
        results = {"generate_keys": run(TOOLS / "generate_keys", "--account", f"{ACCOUNT}-{name}", "-f", key),
                   "sign_update": run(TOOLS / "sign_update", "--key-file", key, file),
                   "generate_appcast": generate_appcast("k-feed", key)}
        read = [t for t, (code, _) in results.items() if code == 0]
        if len(read) == 3:
            # read means: read right. The public keys are the ones OpenSSL derives, the feed has both signatures.
            dump = json.loads(must(TOOLS / "generate_keys", "--account", f"{ACCOUNT}-{name}", "--dump"))
            if [dump[k] for k in ("SUPublicEDKey", "SUPublicMLDSAKey")] != [b64(ed_key), b64(ml_key)] or kinds("k-feed") != "1.0: old+new":
                return "read, but with other keys"
            return ALL_READ
        for tool, (code, text) in results.items():
            if code != 0:
                said[tool].add(clean(text))
        return ALL_REFUSE if not read else "read by " + ", ".join(read) + " only"

    case("K01", lambda: three("default", e + forms["seed-priv"]))
    case("K02", lambda: three("priv-only", e + forms["priv-only"]))
    case("K03", lambda: three("seed-only", e + forms["seed-only"]))
    case("K04", lambda: " | ".join(three(f, e + forms[f]) for f in ("bare-seed", "bare-priv", "oqskeypair")))
    case("K05", lambda: three("ml-first", forms["seed-only"] + e))
    case("K06", lambda: three("go", e + forms["go"]))
    case("K07", lambda: three("ml-alone", forms["seed-only"]))
    case("K08", lambda: three("ed-alone", e))
    case("K09", lambda: " | ".join(sorted(said["generate_keys"])))
    case("K10", lambda: " | ".join(sorted(said["sign_update"] | said["generate_appcast"])))
    exported = work / "k/exported.key"
    must(TOOLS / "generate_keys", "--account", f"{ACCOUNT}-seed-only", "-x", exported)
    case("K11", lambda: "same bytes" if exported.read_text() == e + forms["seed-only"] else "different")
    code, text = run(GO, "public", both)
    named = "openssl pkey -provparam ml-dsa.output_formats=seed-only" in text
    case("K12", lambda: ("read" if code == 0 else "refused") + (", names the seed-only command" if named else ""))
    print("  Go says:", clean(text) if code else "")


# ---------------------------------------------------------------- M: a key from before, taken over
def old_key():
    old, new = f"{ACCOUNT}-old", f"{ACCOUNT}-pair"
    must(OLD_GENERATE_KEYS, "--account", old)
    ed_old = must(OLD_GENERATE_KEYS, "--account", old, "-p").strip()
    file = work / "m-old.key"
    must(OLD_GENERATE_KEYS, "--account", old, "-x", file)
    # an account of its own: the item that the other program made would open a question of the keychain
    here = f"{ACCOUNT}-from-2.11.2"
    must(TOOLS / "generate_keys", "--account", here, "-f", file)

    def dump(account):
        return json.loads(must(TOOLS / "generate_keys", "--account", account, "--dump"))

    case("M01", lambda: "same" if dump(here) == {"SUPublicEDKey": ed_old} else "different")
    code, text = run(TOOLS / "generate_keys", "--account", here, stdin=b"")
    case("M02", lambda: f"exit {code}, {'a note' if 'can be migrated' in text else 'no note'}, "
                + ("an ML-DSA key" if "SUPublicMLDSAKey" in dump(here) else "no ML-DSA key"))
    terminal, end = pty.openpty()
    p = subprocess.Popen([TOOLS / "generate_keys", "--account", here], stdin=end, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    os.write(terminal, f"y\n{new}\n".encode())
    said = p.communicate(timeout=60)[0].decode()
    os.close(terminal), os.close(end)
    print("  it says:", clean(said[said.find("Migrated"):].split("\n")[0]))
    pair = dump(new)
    case("M03", lambda: f"{'same' if pair['SUPublicEDKey'] == ed_old else 'other'} EdDSA key, "
                f"{'an' if len(base64.b64decode(pair.get('SUPublicMLDSAKey', ''))) == 2592 else 'no'} ML-DSA key beside it")
    case("M04", lambda: "EdDSA key only, same" if dump(here) == {"SUPublicEDKey": ed_old} else "changed")
    key_file = work / "m-pair.key"
    must(TOOLS / "generate_keys", "--account", new, "-x", key_file)
    update = write("m-update.zip", os.urandom(50_000))
    signed = json.loads(must(TOOLS / "sign_update", "--key-file", key_file, "--dump", update))
    out = Outside("m", base64.b64decode(ed_old), base64.b64decode(pair["SUPublicMLDSAKey"]))
    case("M05", lambda: " ".join((out.openssl_ed(update, base64.b64decode(signed["edSignature"])),
                          out.openssl_ml(update, base64.b64decode(signed["mlDsaSignature"])))))


# ---------------------------------------------------------------- run
def main():
    print(f"planned {len(PLAN)} cases")
    print(must(OPENSSL, "version").strip())
    keys = None

    def group(title, work_to_do):
        print(f"\n=== {title}", flush=True)
        try:
            return work_to_do()
        except Exception as error:  # the cases of this group that are missing are counted at the end
            print(f"  stopped: {type(error).__name__}: {clean(str(error))}")

    try:
        keys = group("signatures in both directions, and the verifier for three kinds of apps", signatures)
        if keys:
            key_file, ed_key, ml_key, out = keys
            group("generate_appcast", lambda: appcasts(key_file, ed_key, ml_key, out))
            group("real updates", lambda: updates(ed_key, ml_key))
        group("key files", key_files)
        group("a key from before", old_key)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    missing = [n for n in PLAN if n not in measured]
    different = [n for n in measured if measured[n] != PLAN[n][1]]
    print(f"\nnot measured: {' '.join(missing) or 'none'}\ndifferent from the plan: {' '.join(different) or 'none'}")
    print(f"SUMMARY planned={len(PLAN)} measured={len(measured)} differ={len(different)}")
    return 1 if missing or different else 0


sys.exit(main())
