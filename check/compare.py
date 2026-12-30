#!/usr/bin/env python3
"""Compares what the two programs computed with what stands in spake2.json.

  compare.py cases FOLDER   spake2.json, and a file for each of its fields in which that field is changed in
                            the first vector of every ciphersuite; as JSON and as plain lines
  compare.py table WORK     WORK/in has the cases, WORK/out/PROGRAM/CASE what a program printed; writes the tables

A program prints one line for each value: VECTOR SIDE FIELD HEX. Side A computes from w, x and pB of the file,
side B from w, y and pA. "refuse": one bit of pA or pB was changed, "refused" or "accepted".
Every comparison is planned here. A value that is missing, different or not planned is an error.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHARED = ("K", "TT", "Hash(TT)", "Ke", "Ka", "KcA", "KcB", "A conf", "B conf")
CHANGES = ("A", "B", "w", "x", "y", "pA", "pB") + SHARED
SUITES = {
    "SPAKE2-P384-SHA256-HKDF-HMAC": ("P-384", "SHA256"),
    "SPAKE2-P384-SHA512-HKDF-HMAC": ("P-384", "SHA512"),
    "SPAKE2-P521-SHA512-HKDF-HMAC": ("P-521", "SHA512"),
    "SPAKE2-edwards25519-SHA256-HKDF-HMAC": ("edwards25519", "SHA256"),
    "SPAKE2-edwards448-SHA512-HKDF-HMAC": ("edwards448", "SHA512"),
}
# Which ciphersuites a program has, and how many comparisons there have to be: 4 vectors, and for each of them
# 10 values on side A, 10 on side B, 2 refusals.
PROGRAMS = {
    "go": ("Go: crypto/elliptic, edwards25519, CIRCL", tuple(SUITES), 5 * 4 * 22),
    "openssl": ("OpenSSL", tuple(SUITES)[:3], 3 * 4 * 22),
}


def plan(program, vectors):
    want = {}
    for n, v in enumerate(vectors):
        if v["ciphersuite"] in PROGRAMS[program][1]:
            for side, own in (("A", "pA"), ("B", "pB")):
                for field in (own, *SHARED):
                    want[n, side, field.replace(" ", "_")] = v[field]
            want[n, "refuse", "pA"] = want[n, "refuse", "pB"] = "refused"
    return want


def change(vectors, field):
    out = []
    for v in vectors[::4]:  # the first of each ciphersuite: A='server', B='client'
        v, old = dict(v), v[field]
        last = chr(ord(old[-1]) ^ 1) if field in "AB" else format(int(old[-1], 16) ^ 1, "x")
        v[field] = old[:-1] + last
        out.append(v)
    return out


def plain(vectors):
    """For the program in C, which has no reader for JSON. Of what it has to compute only the confirmations are
    in here: it has to refuse them when a message was changed."""
    for n, v in enumerate(vectors):
        if v["ciphersuite"] in PROGRAMS["openssl"][1]:
            yield "vector {} {} {}".format(n, *SUITES[v["ciphersuite"]])
            for field in ("A", "B"):
                yield f"{field} {v[field].encode().hex() or '-'}"
            for field in ("w", "x", "y", "pA", "pB", "A conf", "B conf"):
                yield f"{field.replace(' ', '_')} {v[field]}"
            yield "end"


def load(name):
    with open(name) as file:
        return json.load(file)


def cases(folder):
    vectors = load(f"{ROOT}/spake2.json")
    os.makedirs(folder, exist_ok=True)
    files = {"spake2": vectors, **{f"change-{field.replace(' ', '_')}": change(vectors, field) for field in CHANGES}}
    for name, list_ in files.items():
        with open(f"{folder}/{name}.json", "w") as out:
            json.dump(list_, out)
        with open(f"{folder}/{name}.txt", "w") as out:
            out.writelines(line + "\n" for line in plain(list_))
    print(f"{len(files)} cases")


def lines(path):
    got, extra = {}, []
    try:
        with open(path) as file:
            for line in file.read().splitlines():
                word = line.split(" ")
                if len(word) == 4 and (int(word[0]), *word[1:3]) not in got:
                    got[int(word[0]), word[1], word[2]] = word[3]
                elif line != "done":
                    extra.append(line)
    except FileNotFoundError:
        extra.append("no output")
    return got, extra


def table(work):
    wrong, rows, noticed = [], {}, {}
    vectors = load(f"{work}/in/spake2.json")
    if [v["ciphersuite"] for v in vectors] != [s for s in SUITES for _ in range(4)]:
        wrong.append("spake2.json does not have 4 vectors for each of the 5 ciphersuites")
    for program, (title, suites, total) in PROGRAMS.items():
        want = plan(program, vectors)
        got, extra = lines(f"{work}/out/{program}/spake2")
        if len(want) != total:
            wrong.append(f"{title}: {len(want)} comparisons planned, {total} expected")
        wrong += [f"{title}: not planned: {line[:80]}" for line in extra]
        wrong += [f"{title}: not planned: {key}" for key in got.keys() - want.keys()]
        equal = 0
        for key, value in want.items():
            same = got.get(key) == value
            equal += same
            for row in ((vectors[key[0]]["ciphersuite"], key[1]), ("all", "")):
                cell = rows.setdefault(row, {}).setdefault(program, [0, 0])
                cell[0] += same
                cell[1] += 1
            if not same:
                n, side, field = key
                wrong.append(f"{title}, {vectors[n]['ciphersuite']}, vector {n % 4 + 1}, {side} {field}: "
                             + ("different" if key in got else "missing"))
        for field in CHANGES:
            name = f"change-{field.replace(' ', '_')}"
            changed = load(f"{work}/in/{name}.json")
            got, _ = lines(f"{work}/out/{program}/{name}")
            want = plan(program, changed)
            for n, v in enumerate(changed):
                mine = {key: value for key, value in want.items() if key[0] == n}
                if not mine:
                    continue
                if equal != total or not os.path.exists(f"{work}/out/{program}/{name}.ok"):
                    state = "did not run"
                else:
                    state = "red" if any(got.get(key) != value for key, value in mine.items()) else "green"
                noticed.setdefault(field, {}).setdefault(program, []).append(state)
                if state != "red":
                    wrong.append(f"{title}, {v['ciphersuite']}, change of {field}: {state}")

    head = [title for title, *_ in PROGRAMS.values()]
    side = {"A": "side A", "B": "side B", "refuse": "one bit of the other one's message changed, refused", "": ""}
    print("## Equal values, of planned comparisons\n\nA dash: the program does not have this curve.\n")
    print("| ciphersuite | | " + " | ".join(head) + " |\n|---|---|" + "---:|" * len(head))
    for suite, part in [(s, p) for s in SUITES for p in ("A", "B", "refuse")] + [("all", "")]:
        cells = [rows.get((suite, part), {}).get(p) for p in PROGRAMS]
        print(f"| {suite} | {side[part]} | " + " | ".join(f"{c[0]} of {c[1]}" if c else "-" for c in cells) + " |")
    print("\n## One field of the file changed, in one vector of every ciphersuite: does the check turn red?\n")
    print("| changed field | " + " | ".join(head) + " |\n|---|" + "---|" * len(head))
    for field in CHANGES:
        states = [noticed.get(field, {}).get(p, []) for p in PROGRAMS]
        print(f"| {field} | " + " | ".join(f"{s.count('red')} of {len(s)} red" for s in states) + " |")
        for (title, suites, _), s in zip(PROGRAMS.values(), states):
            if len(s) != len(suites):
                wrong.append(f"{title}, change of {field}: {len(s)} vectors, {len(suites)} expected")
    print(f"\n## Result: {'everything as planned' if not wrong else 'NOT as planned'}\n")
    for line in wrong[:40]:
        print(f"- {line}")
    return 1 if wrong else 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("cases", "table"):
        raise SystemExit(__doc__)
    sys.exit({"cases": cases, "table": table}[sys.argv[1]](sys.argv[2]))
