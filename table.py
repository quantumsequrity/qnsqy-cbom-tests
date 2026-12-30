#!/usr/bin/env python3
"""Makes the tables from WORK/results.jsonl and counts the rows. table.py WORK

Ends with 1 when a planned row is missing, so that a green run means: all measured.
"""
import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
names = list(json.loads((pathlib.Path(__file__).resolve().parent / "servers.json").read_text()))
runs = ["21.0.13.1", "21.0.14-ea", "21.0.14-ea+feature", "25.0.5.1", "25.0.5.1+feature", "25.0.5.1+feature+ffdhe"]
modes = ["LDAPS", "StartTLS"]
rows = [json.loads(x) for x in (work / "results.jsonl").read_text().splitlines()] if (work / "results.jsonl").exists() else []
cells = {(r["server"], r["mode"], r["run"]): r for r in rows if "server" in r}


def cell(r):
    if not r:
        return "not measured"
    agreed = ", ".join(r["agreed"]) or "no TLS connection"
    if r["login"] == "yes" and r["test"] == "yes":
        return agreed
    return f"**login: {r['login']}**, test: {r['test']}, {agreed}" + (f", {', '.join(r['alerts'])}" if r["alerts"] else "")


print("## Login through each directory server, and what the two sides agreed on\n")
print("A cell with only a version and a group: the test and the login worked, in all connections of the row.\n")
print("| Server | Mode | " + " | ".join(runs) + " |")
print("|---" * (len(runs) + 2) + "|")
for name in names:
    for mode in modes:
        print(f"| {name} | {mode} | " + " | ".join(cell(cells.get((name, mode, r))) for r in runs) + " |")

print("\n## What Java offered\n")
print("| Java | Bytes of the ClientHello | Arrived in pieces | Key shares | Groups |\n|---|---|---|---|---|")
for r in runs:
    mine = [c for k, c in cells.items() if k[2] == r]
    for groups in sorted({g for c in mine for g in c["offered"]}):
        some = [c for c in mine if groups in c["offered"]]
        spread = lambda key: "-".join(str(x) for x in sorted({min(v for c in some for v in c[key]), max(v for c in some for v in c[key])}))
        print(f"| {r} | {spread('client_hello')} | {spread('pieces')} | {'; '.join(sorted({s for c in some for s in c['key_shares']}))} | {groups} |")

print("\n## What did not work\n")
for r in rows:
    if r.get("start") == "no":
        print(f"- {r['run']}: Keycloak does not start. {r['said'][0]}")
    elif r["login"] != "yes" or r["test"] != "yes":
        print(f"- {r['run']}, {r['server']}, {r['mode']}: login {r['login']}. Log: {'; '.join(r.get('said', [])) or 'nothing'}")

planned = {(n, m, r) for n in names for m in modes for r in runs}
missing = sorted(planned - set(cells))
unread = sorted(k for k in planned & set(cells) if not cells[k]["connections"])
start = [r for r in rows if r.get("start") == "no"]
print(f"\n{len(planned & set(cells))} of {len(planned)} planned rows measured, {sum(c['connections'] for c in cells.values())} TLS connections read.")
if missing or unread or len(start) != 1 or start[0]["run"] != "21.0.13.1+feature":
    print(f"\nNOT COMPLETE. {len(missing)} rows are missing, the first ones: {missing[:3]}. {len(unread)} rows have no connection, the first ones: {unread[:3]}. "
          f"Not started: {[r['run'] for r in start]}, planned: ['21.0.13.1+feature'].")
    sys.exit(1)
print("\nAll planned rows were measured.")
