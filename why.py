#!/usr/bin/env python3
"""The lines of a long xcodebuild log that say why the build failed: why.py LOG"""
import re, sys

lines = open(sys.argv[1], encoding="utf-8", errors="replace").read().splitlines()
found = [n for n, line in enumerate(lines) if re.match(r"(\S.{0,300}: )?(fatal )?error: ", line) or "The following build commands failed" in line]
for n in found[:25]:
    for line in lines[n:n + (12 if "commands failed" in lines[n] else 1)]:
        print(line[:400])
print("\n".join(line for line in lines if line.startswith("** ")))
