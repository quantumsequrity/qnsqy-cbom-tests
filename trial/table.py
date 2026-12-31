#!/usr/bin/env python3
"""Makes RESULT.md from the results of all jobs: table.py FOLDER NUMBER

FOLDER holds the *.jsonl files, NUMBER is how many cases the workflow expects. The program ends with an error when a planned case has no
result, when the bytes on the wire and OpenSSL's trace say different things, or when the number of planned cases is another one.
A handshake that fails is a result, and stands in a section of its own.
"""
import glob
import json
import os
import re
import statistics
import sys

import cases

SHORT = (  # the version as the program prints it: the words for the table
    (r"^curl ([\d.]+).*?((?:Open|Libre)SSL|Schannel|SecureTransport|GnuTLS)(?:/([\w.]+))?.*", r"curl \1 with \2 \3"),
    (r"^OpenSSL (\S+).*", r"OpenSSL \1"),
    (r"^gnutls-(?:cli|serv) ([\d.]+).*", r"GnuTLS \1"),
    (r"^go(\d.*)", r"Go \1"),
    (r"^(Java [\d._]+).*", r"\1"),
    (r"^Node\.js v(\S+), (OpenSSL [\d.]+).*", r"Node.js \1 with \2"),
    (r"^(Python [\d.]+) (OpenSSL \S+).*", r"\1 with \2"),
    (r"^build version: Mbed TLS ([\d.]+).*", r"Mbed TLS \1"),
    (r"^NSS (?:\d+:)?([\d.]+).*", r"NSS \1"),
    (r"^BoringSSL 14\.0\.0.*", r"BoringSSL of Android 14"),
    (r"^nginx version: nginx/(\S+).*(OpenSSL [\w.]+).*", r"nginx \1 with \2"),
    (r"^Server version: Apache/([\d.]+).*libssl\S* ([\d.]+).*", r"Apache httpd \1 with OpenSSL \2"),
    (r"^HAProxy version ([\d.]+).*(OpenSSL [\w.]+).*", r"HAProxy \1 with \2"),
)


def label(row):
    version = row["version"].strip()
    for pattern, words in SHORT:
        if re.match(pattern, version):
            version = re.sub(pattern, words, version).strip()
            break
    if row["who"].startswith("curl-"):
        return "%s (%s)" % (version, row["what"].replace("curl of ", ""))
    if re.search(r"windows|macos", row["who"]):
        return "%s (%s)" % (row["what"], version)
    if ", ssl_ecdh_curve" in row["what"]:
        return version + " and " + row["what"].split(", ")[1]
    if row["who"] == "rustls-xh":
        return version + " (rustls)"
    return version


def answer(row, before=None):
    """What a client got: the group, and whether it cost one more round trip. Bold when it is not what list A gave."""
    if not row["done"]:
        text = "fails: " + (row["alert"] or "no alert")
    else:
        text = row["group"] + (", one more round trip" if row["retry"] else "")
        if row["retry"] and row["retry"] != row["group"]:
            text += " (asked for %s)" % row["retry"]
    return "**%s**" % text if before is not None and text != answer(before) else text


def table(head, rows):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(r) + " |" for r in rows]) + "\n"


def grouped(rows, order, old):
    """Clients that send the same key shares and get the same answers share a line."""
    lines = {}
    for who in dict.fromkeys(c.name for c in cases.CLIENTS):
        three = [rows.get("client/%s/%s/%s" % (who + old, order, a)) for a in cases.LISTS]
        if None in three:
            continue
        if old == "" and three[0]["tls"] != "1.3" or old and three[0]["tls"] != "1.2":
            continue
        cells = (" + ".join(three[0]["shares"]) or "none",) + tuple(answer(r, None if r is three[0] else three[0]) for r in three)
        lines.setdefault(cells, []).append(label(three[0]))
    return [["; ".join(names)] + list(cells) for cells, names in lines.items()]


def main(folder, expected):
    planned = [case for _, case in cases.planned()]
    rows, speed = {}, []
    for path in sorted(glob.glob(os.path.join(folder, "**", "*.jsonl"), recursive=True)):
        with open(path, encoding="utf-8") as f:
            for line in f:
                row = json.loads(line)
                if "case" in row:
                    rows[row["case"]] = row
                else:
                    speed.append(row)
    missing = [case for case in planned if case not in rows]
    differ = [case for case in planned if case in rows and rows[case]["differ"]]
    failed = [case for case in planned if case in rows and not rows[case]["done"]]
    other = [case for case in planned if case in rows and not rows[case]["same"]]
    out = []
    say = out.append
    say("# Three default group lists of OpenSSL: what clients and servers get\n")
    if os.environ.get("GITHUB_RUN_ID"):
        say("Run: %s/%s/actions/runs/%s\n" % tuple(os.environ[x] for x in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID")))
    say("Cases planned %d, measured %d. Bytes on the wire and trace of OpenSSL differ in %d. Handshakes that did not complete: %d.\n" % (
        len(planned), len(planned) - len(missing), len(differ), len(failed)))
    say(table(["", "Default list", "Where"], [[a, "`%s`" % cases.LISTS[a], where] for a, where in zip(cases.LISTS, (
        "master at the base of the pull request, cc59d184", "[pull request 34804](https://github.com/openssl/openssl/pull/34804), 3acb3c4a",
        "the proposal in its review, applied to 3acb3c4a"))]))
    say("`*` = a key share is sent, `/` = the next tuple. **Bold** = not the same as with list A. \"One more round trip\" = the server sent a HelloRetryRequest.\n")
    say("## 1. Clients that talk to a server with list A, B or C\n")
    say("`openssl s_server` with its defaults. Between the groups of one tuple the order of the client counts.\n")
    head = ["Clients", "Key shares they send", "A", "B", "C"]
    say(table(head, grouped(rows, "client", "")))
    say("The same with `-serverpref`: the order of the server counts.\n")
    say(table(head, grouped(rows, "server", "")))
    say("## 2. TLS 1.2: clients without TLS 1.3, or with an option that switches it off\n")
    one = [[r[0]] + r[2:] for r in grouped(rows, "client", "-tls1.2")]
    two = [[r[0]] + r[2:] for r in grouped(rows, "server", "-tls1.2")]
    for who in dict.fromkeys(c.name for c in cases.CLIENTS):  # those that have nothing newer
        for order, some in (("client", one), ("server", two)):
            three = [rows.get("client/%s/%s/%s" % (who, order, a)) for a in cases.LISTS]
            if None not in three and three[0]["tls"] == "1.2":
                some.append([label(three[0])] + [answer(r, None if r is three[0] else three[0]) for r in three])
    say("The order of the client counts (default):\n")
    say(table([head[0]] + head[2:], one))
    say("The order of the server counts (`-serverpref`):\n")
    say(table([head[0]] + head[2:], two))
    say("## 3. A client with list A, B or C that talks to a server\n")
    sizes = {a: sorted({(r["first"], " + ".join(r["shares"])) for r in rows.values() if r["case"].startswith("server/") and r["list"] == a and r["shares"]}) for a in cases.LISTS}
    for a in cases.LISTS:
        say("- %s: first message %s" % (a, "; ".join("%d bytes, key shares %s" % s for s in sizes[a])))
    say("\n`openssl s_client` with its defaults and the name localhost.\n")
    lines = []
    for s in cases.SERVERS:
        for old in ("", "-tls1.2"):
            three = [rows.get("server/%s/%s" % (s.name + old, a)) for a in cases.LISTS]
            if None not in three:
                lines.append([label(three[0]), "1.2 with `-tls1_2`" if old else three[0]["tls"] or "none"]
                             + [answer(r, None if r is three[0] else three[0]) for r in three])
    say(table(["Server", "TLS", "A", "B", "C"], lines))
    say("## 4. Work of the server for one key exchange, all on one machine\n")
    say("%s\n" % ", ".join(sorted({r["cpu"] for r in speed})))
    lines = []
    for row in speed:
        lines.append([row["build"], row["group"], "%.0f" % statistics.median(row["encaps"]), "%.0f" % statistics.median(row["handshake"])])
    say(table(["Build of list A", "Group", "`openssl speed`, one encapsulation, µs", "processor time of `s_server` for one handshake, µs"], lines))
    say("## 5. Handshakes that did not complete\n")
    say("\n".join("- %s: %s, exit %s, %s" % (c, rows[c]["alert"] or "no alert", rows[c]["exit"], rows[c]["said"].replace("\n", " ")) for c in failed) or "None.")
    say("\n## 6. Versions\n")
    seen = {}
    for case in planned:
        if case in rows:
            r = rows[case]
            seen.setdefault((case.split("/")[0], r["who"].replace("-tls1.2", "")), r)
    say(table(["", "Name in the cases", "It says", "Image", "Groups it offers"], [
        [kind, who, r["version"].replace("|", "/")[:160], "`%s`" % r["image"] if r["image"] else "on the machine",
         ", ".join(r["offered"]) if kind == "client" else ""] for (kind, who), r in seen.items()]))
    say("<details><summary>Every case</summary>\n\n```")
    for case in planned:
        r = rows.get(case)
        say("%-52s %s" % (case, "MISSING" if r is None else "%s | %s bytes | TLS %s %s | %s | %s round trips | %s%s" % (
            " + ".join(r["shares"]) or "no key share", r["first"], r["tls"], r["group"], "retry for " + r["retry"] if r["retry"] else "no retry", r["trips"],
            "complete" if r["done"] else "NOT COMPLETE", "" if r["same"] else " | %d connections, not all the same" % r["connections"])))
    say("```\n\n</details>")
    with open("RESULT.md", "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")
    for word, some in (("MISSING", missing), ("WIRE AND TRACE DIFFER", differ), ("NOT COMPLETE", failed), ("CONNECTIONS DIFFER", other)):
        for case in some:
            print(word, case)
    builds = {r["build"] for r in speed}
    print("SPEED lines: %d of %d" % (len(speed), 10))
    print("SUMMARY planned=%d measured=%d differ=%d" % (len(planned), len(planned) - len(missing), len(differ)))
    if len(planned) != int(expected) or missing or differ or len(speed) != 10 or len(builds) != 2:
        sys.exit("not a complete result")


if __name__ == "__main__":
    main(*sys.argv[1:3])
