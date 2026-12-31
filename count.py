#!/usr/bin/env python3
"""count.py N: puts the results of the N jobs together, counts them, and prints the table by server."""
import glob, json, sys

CURVE, DH = "tls-deprecated-elliptic-curve", "tls-deprecated-dh-dsa"
files = [json.load(open(f)) for f in sorted(glob.glob("results/*.json"))]
planned, r = sum(f["planned"] for f in files), [x for f in files for x in f["results"]]


def right(rows, which):
    return "%d of %d" % (sum(1 for x in rows if not x[which]), len(rows))


print("%-46s %-14s %-24s %-14s" % ("answers that are right", "dh-dsa", "elliptic-curve", "elliptic-curve with changed.patch"))
for s in dict.fromkeys(x["server"] for x in r):
    c, d = ([x for x in r if x["server"] == s and x["template"] == t] for t in (CURVE, DH))
    print("%-46s %-14s %-24s %-14s" % (s, right(d, "differs"), right(c, "differs"), right(c, "changed_differs")))
c, d = ([x for x in r if x["template"] == t] for t in (CURVE, DH))
print("%-46s %-14s %-24s %-14s" % ("all", right(d, "differs"), right(c, "differs"), right(c, "changed_differs")))


def cause(x, text):
    if x["special"] == "DSA certificate":
        return "server answers in TLS 1.3, where its DSA certificate cannot be used: reported, but no handshake can finish"
    if "certificate:" in text:
        return "certificate in TLS 1.3 not reported"
    if x["special"] == "TLS 1.2 only, P-384 certificate":
        return "X25519 and P-256 not reported, TLS 1.2 only with a P-384 certificate"
    return "curve of TLS 1.2 asked in TLS 1.3: " + ("not reported" if text.startswith("not") else "reported, but no client can use it")


print("\ndifferent answers, by cause (an answer can have two):")
causes = {}
for x in r:
    for k in {cause(x, t) for t in x["differs"]}:
        causes.setdefault(k, []).append("%s | %s" % (x["server"], x["special"]))
for k, where in sorted(causes.items()):
    print("  %s: %d" % (k, len(where)))
    for w in where:
        print("     " + w)
small = [x for x in r if x["template"] == CURVE and x["versions"] == ["1.3"] and any(t.startswith("certificate:") for t in x["there"]["1.3"])]
missed = {x["server"] + " | " + x["special"] for x in small if any("certificate:" in t for t in x["differs"])}
first = {x["server"] + " | " + x["special"] for x in small if x["hello_first"]}
print("\nTLS 1.3 only, with a P-256 or Ed25519 certificate: %d cases, certificate not reported in %d" % (len(small), len(missed)))
print("  server sends its ServerHello before it chooses a certificate (asked with openssl s_client -sigalgs ed448): %d, %d of them among the not reported" % (len(first), len(first & missed)))
print("  not reported for another reason: %s" % (", ".join(sorted(missed - first)) or "none"))
# the control: what the template says about one server, held against what is there on another one, has to be different
def one(server, special):
    return next(x for x in r if server in x["server"] and special in x["special"] and x["template"] == CURVE)
says, there = one("OpenSSL 3.5", "as it comes, P-256")["says"], one("OpenSSL 3.0", "P-384 only")["there"]
control = set(says) != set(there["1.2"]) | set(there["1.3"])
print("\ncontrol (one server's answer against another server's truth has to differ): %s" % ("differs" if control else "DOES NOT DIFFER"))
print("planned %d answers, measured %d, right %d, different %d" % (planned, len(r), sum(1 for x in r if not x["differs"]), sum(1 for x in r if x["differs"])))
sys.exit(0 if control and len(r) == planned and len(files) == int(sys.argv[1]) else 1)
