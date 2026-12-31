#!/usr/bin/env python3
"""count.py: puts the results of all jobs together, counts them, and prints the table by TLS library."""
import glob, json, sys

files = [json.load(open(f)) for f in sorted(glob.glob("results/*.json"))]
planned, r = sum(f["planned"] for f in files), [x for f in files for x in f["results"]]
servers = list(dict.fromkeys(x["server"] for x in r))
print("%-48s %-22s %-22s" % ("server", "elliptic-curve", "dh-dsa"))
for s in servers:
    row = []
    for t in ("tls-deprecated-elliptic-curve", "tls-deprecated-dh-dsa"):
        mine = [x for x in r if x["server"] == s and x["template"] == t]
        row.append("%d of %d the same" % (sum(1 for x in mine if not x["differs"]), len(mine)))
    print("%-48s %-22s %-22s" % (s, *row))
print("\ndifferent:")
for x in r:
    for d in x["differs"]:
        print("  %s | %s | %s | %s" % (x["server"], x["special"], x["template"], d))
# the control: what the template says about one server, held against what is there on another one, has to be different
def one(server, special):
    return next(x for x in r if server in x["server"] and special in x["special"] and x["template"] == "tls-deprecated-elliptic-curve")
says, there = one("OpenSSL 3.5", "as it comes, P-256")["says"], one("OpenSSL 3.0", "P-384 only")["there"]
control = set(says) != set(there["1.2"]) | set(there["1.3"])
print("\ncontrol (one server's answer against another server's truth has to differ): %s" % ("differs" if control else "DOES NOT DIFFER"))
found = sum(len(x["says"]) for x in r)
print("planned %d answers, measured %d, same %d, different %d; %d findings printed by the templates" % (planned, len(r), sum(1 for x in r if not x["differs"]), sum(1 for x in r if x["differs"]), found))
sys.exit(0 if control and len(r) == planned and len(files) == int(sys.argv[1]) else 1)
