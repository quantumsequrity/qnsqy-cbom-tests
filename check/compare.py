#!/usr/bin/env python3
"""Compares what the programs computed with what stands in the vector files.

  compare.py cases FOLDER   the two files, and 27 small ones in which one field is changed; as JSON and as plain lines
  compare.py table WORK     WORK/in has the cases, WORK/out/PROGRAM/CASE what a program printed, CASE.rc its exit
                            code; writes the tables

A program prints one line for each value: VECTOR SIDE FIELD HEX. SIDE is
  make     computed from the two seeds alone (key pairs, encapsulation, key schedule, sealing, exports)
  open     computed on the receiver's side from skRm, enc and the ciphertexts of the file
  refuse   one byte of enc, of pkRm or of a ciphertext was changed: "refused" or "accepted"
Every comparison is planned here. A value that is missing, different or not planned is an error.
"""
import copy
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = {"p384": 16, "p384-sha384": 8}
KEM = ("skRm", "skEm", "pkRm", "pkEm", "enc", "shared_secret")
SCHEDULE = ("key_schedule_context", "secret", "key", "base_nonce", "exporter_secret")

# Every program does the KEM for all 24 vectors. The rest as far as the program can: which fields of the key
# schedule it shows, whether it shows the nonces, which vectors it can do, and the total, counted by hand.
PROGRAMS = {
    "go": ("Go crypto/hpke", SCHEDULE, True, lambda v: v["mode"] == 0, 24 * 9 + 12 * 11 + 9 * (3 * 257 + 1)),
    "circl": ("CIRCL", SCHEDULE[2:], False, lambda v: v["aead_id"] != 0xFFFF, 24 * 9 + 18 * 9 + 18 * (2 * 257 + 1)),
    "openssl": ("OpenSSL", (), False, lambda v: True, 24 * 9 + 24 * 6 + 18 * (2 * 257 + 1)),
    "reference": ("reference code", SCHEDULE, True, lambda v: True, 24 * 9 + 24 * 11 + 18 * (3 * 257 + 1)),
}

# One hex digit, or one number, is changed in each of these. The first two vectors of p384.json: base and psk mode.
INPUTS = ("mode", "kem_id", "kdf_id", "aead_id", "info", "ikmR", "ikmE", "encryptions[128].aad",
          "exports[2].exporter_context", "exports[2].L")
CHANGES = [(0, f) for f in INPUTS + KEM + SCHEDULE + ("encryptions[128].ct", "encryptions[128].nonce",
                                                      "encryptions[128].pt", "exports[2].exported_value")]
CHANGES += [(1, "psk"), (1, "psk_id")]


def boring(v):
    """What BoringSSL's translate_test_vectors.py keeps."""
    return v["mode"] == 0 and v["kdf_id"] in (1, 2) and v["aead_id"] != 0xFFFF


def plan(program, vectors):
    _, shown, nonces, can, _ = PROGRAMS[program]
    want = {}
    for n, v in enumerate(vectors):
        for field in KEM + (shown if can(v) else ()):
            want[n, "make", field] = v[field]
        want[n, "open", "shared_secret"] = v["shared_secret"]
        want[n, "refuse", "enc"] = want[n, "refuse", "pkRm"] = "refused"
        if not can(v):
            continue
        for i, e in enumerate(v["encryptions"]):
            if nonces:
                want[n, "make", f"encryptions[{i}].nonce"] = e["nonce"]
            want[n, "make", f"encryptions[{i}].ct"] = e["ct"]
            want[n, "open", f"encryptions[{i}].pt"] = e["pt"]
        for i, x in enumerate(v["exports"]):
            want[n, "make", f"exports[{i}].exported_value"] = x["exported_value"]
            want[n, "open", f"exports[{i}].exported_value"] = x["exported_value"]
        if v["encryptions"]:
            want[n, "refuse", "ct"] = "refused"
    return want


def place(vector, field):
    """The object and the key that a name such as encryptions[128].ct stands for."""
    where, *rest = re.findall(r"\w+", field)
    return (vector[where][int(rest[0])], rest[1]) if rest else (vector, where)


def change(vectors, n, field):
    vectors = copy.deepcopy(vectors)
    where, key = place(vectors[n], field)
    old = where[key]
    where[key] = old + 1 if isinstance(old, int) else old[:-1] + format(int(old[-1], 16) ^ 1, "x")
    return vectors


def plain(vectors):
    """For the program in C, which has no reader for JSON. The values it has to compute are not in here."""
    for n, v in enumerate(vectors):
        yield f"vector {n} {v['mode']} {v['kem_id']} {v['kdf_id']} {v['aead_id']}"
        for field in ("info", "ikmR", "ikmE", "psk", "psk_id", "skRm", "pkRm", "enc"):
            yield f"{field} {v.get(field) or '-'}"
        for e in v["encryptions"]:
            yield f"encryption {e['aad'] or '-'} {e['pt'] or '-'} {e['ct']}"
        for x in v["exports"]:
            yield f"export {x['exporter_context'] or '-'} {x['L']}"
        yield "end"


def cases(folder):
    vectors = {name: json.load(open(f"{ROOT}/{name}.json")) for name in FILES}
    small = vectors["p384"][:2]
    vectors |= {f"change-{n}-{field}": change(small, n, field) for n, field in CHANGES}
    os.makedirs(folder, exist_ok=True)
    for name, list_ in vectors.items():
        with open(f"{folder}/{name}.json", "w") as out:
            json.dump(list_, out, separators=(",", ":"))
        with open(f"{folder}/{name}.txt", "w") as out:
            out.write("\n".join(plain(list_)) + "\n")
    print(f"{len(vectors)} cases")


def lines(name):
    got = {}
    try:
        for line in open(name):
            n, side, field, value = line.split()
            if (int(n), side, field) in got:
                raise SystemExit(f"{name}: {n} {side} {field} is there twice")
            got[int(n), side, field] = value
    except FileNotFoundError:
        pass
    return got


def table(work):
    load = lambda case: json.load(open(f"{work}/in/{case}.json"))
    wrong = []
    rows = {}
    noticed = {}
    for program, (title, _, _, can, total) in PROGRAMS.items():
        done = 0
        for case, size in FILES.items():
            vectors = load(case)
            if len(vectors) != size:
                wrong.append(f"{case} has {len(vectors)} vectors, not {size}")
            want, got = plan(program, vectors), lines(f"{work}/out/{program}/{case}")
            for key in want.keys() | got.keys():
                row = rows.setdefault((key[1], re.sub(r"\[\d+\]", "[ ]", key[2])), {}).setdefault(program, [0, 0])
                row[1] += key in want
                if key in want and got.get(key) == (want[key] or "-"):
                    row[0] += 1
                    done += 1
                elif len(wrong) < 40:
                    wrong.append(f"{title}, {case}, vector {key[0]}, {key[1]} {key[2]}: "
                                 + ("missing" if key not in got else "not planned" if key not in want else "different"))
        rows.setdefault(("", "all"), {})[program] = [done, total]
        if done != total:
            wrong.append(f"{title}: {done} of {total} comparisons are equal")

        small = load("p384")[:2]
        for n, field in CHANGES:
            keys = plan(program, small)
            if not (can(small[n]) if field in INPUTS or n else any(k[0] == n and k[2] == field for k in keys)):
                continue  # this program does not show the field
            changed, got = plan(program, load(f"change-{n}-{field}")), lines(f"{work}/out/{program}/change-{n}-{field}")
            if done != total or not os.path.exists(f"{work}/out/{program}/change-{n}-{field}.rc"):
                state = "did not run"
            else:
                state = "red" if any(k not in got or got[k] != (changed.get(k) or "-") for k in keys) else "green"
            noticed.setdefault((n, field), {})[program] = state
            if state != "red":
                wrong.append(f"{title}, change of {field}: {state}")

    # BoringSSL compares by itself: how many vectors its own test read, and whether it passed.
    boring_rows = []
    for case in [*FILES, *(f"change-{n}-{field}" for n, field in CHANGES)]:
        good = case in FILES
        expected = sum(map(boring, load(case) if good else load("p384")[:2]))
        field = case.split("-", 2)[-1]
        if not good and (case.startswith("change-1") or field in SCHEDULE + ("skEm", "pkEm", "encryptions[128].nonce")):
            continue  # not in BoringSSL's form of the file
        try:
            count, result = open(f"{work}/out/boringssl/{case}").read().split()
        except (FileNotFoundError, ValueError):
            count, result = "0", "missing"
        passed = int(count) == expected and result == "passed"
        if good:
            boring_rows.append(f"{case}.json: {count} vectors, {result}")
            if not passed:
                wrong.append(f"BoringSSL, {case}: {count} vectors, {result}, expected {expected} passed")
        else:
            state = "did not run" if result == "missing" else "green" if passed else "red"
            noticed[int(case[7]), field]["boringssl"] = state
            if state != "red":
                wrong.append(f"BoringSSL, change of {field}: {state}")

    head = [title for title, *_ in PROGRAMS.values()]
    side = {"make": "computed from the seeds", "open": "receiver's side", "refuse": "one byte changed, refused", "": ""}
    order = [("make", f) for f in KEM + SCHEDULE] + [("make", "encryptions[ ].nonce"), ("make", "encryptions[ ].ct"),
             ("make", "exports[ ].exported_value"), ("open", "shared_secret"), ("open", "encryptions[ ].pt"),
             ("open", "exports[ ].exported_value"), ("refuse", "enc"), ("refuse", "pkRm"), ("refuse", "ct"), ("", "all")]
    print("## Equal values, of planned comparisons\n\nA dash: the program does not show this value.\n")
    print("| | field | " + " | ".join(head) + " |\n|---|---|" + "---:|" * len(head))
    for key in order + sorted(rows.keys() - set(order)):
        cells = [rows.get(key, {}).get(p) for p in PROGRAMS]
        print(f"| {side[key[0]]} | {key[1]} | " + " | ".join(f"{c[0]} of {c[1]}" if c else "-" for c in cells) + " |")
    print("\nBoringSSL's own test HPKETest.VerifyTestVectorsP384, file translated with its own script: " + "; ".join(boring_rows) + ".")

    names = [*PROGRAMS, "boringssl"]
    print("\n## One field of the file changed: does the check turn red?\n")
    print("| changed field | " + " | ".join(head + ["BoringSSL"]) + " |\n|---|" + "---|" * len(names))
    for (n, field), by in noticed.items():
        print(f"| {field} | " + " | ".join(by.get(p, "-") for p in names) + " |")
    for n, field in CHANGES:
        if "red" not in noticed.get((n, field), {}).values():
            wrong.append(f"nobody notices the change of {field}")

    print(f"\n## Result: {'everything as planned' if not wrong else 'NOT as planned'}\n")
    for line in wrong[:40]:
        print(f"- {line}")
    return 1 if wrong else 0


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["cases", folder]:
            cases(folder)
        case ["table", work]:
            sys.exit(table(work))
        case _:
            raise SystemExit(__doc__)
