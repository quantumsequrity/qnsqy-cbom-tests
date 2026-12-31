#!/usr/bin/env python3
"""Counts the tests in the result bundles of xcodebuild: count_tests.py PLANNED BUNDLE [PLANNED BUNDLE ...]"""
import collections, json, subprocess, sys


def cases(node):
    if node.get("nodeType") == "Test Case":
        yield node
    for child in node.get("children", []):
        yield from cases(child)


def messages(node):
    if node.get("nodeType") == "Failure Message":
        yield node.get("name", "")
    for child in node.get("children", []):
        yield from messages(child)


wrong = 0
for planned, bundle in zip(sys.argv[1::2], sys.argv[2::2]):
    out = subprocess.run(["xcrun", "xcresulttool", "get", "test-results", "tests", "--path", bundle], capture_output=True, check=True).stdout
    tests = [c for node in json.loads(out)["testNodes"] for c in cases(node)]
    count = collections.Counter(t.get("result", "?") for t in tests)
    print(f"{bundle.rsplit('/', 1)[-1]}: planned {planned}, run {len(tests)}, " + ", ".join(f"{k} {v}" for k, v in sorted(count.items())))
    for t in tests:
        if "MLDSA" in t["name"] and t.get("result") == "Passed":
            print("  passed:", t["name"])
        if t.get("result") != "Passed":
            print(f"  {t.get('result')}: {t.get('nodeIdentifier', t['name'])}")
            for m in list(messages(t))[:3]:
                print("    ", m[:400])
    wrong += len(tests) != int(planned) or count["Passed"] != len(tests)
sys.exit(1 if wrong else 0)
