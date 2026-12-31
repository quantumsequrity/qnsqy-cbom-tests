#!/usr/bin/env python3
"""The work of a server for one key exchange, in two ways: speed.py NAME PROGRAM FILE. Adds one line of JSON for every group to FILE.

1. "openssl speed": the time of one encapsulation. That is the server's part: its own key pair and the shared secret.
2. The processor time of s_server for one complete TLS 1.3 handshake with an ECDSA P-256 certificate, while s_time connects for some seconds.
   Before that, one connection with a trace shows that both sides use this group and need no HelloRetryRequest.
"""
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile

import hello

GROUPS = {"X25519": "X25519", "P-256": "ECP-256", "P-384": "ECP-384", "X448": "X448", "X25519MLKEM768": "X25519MLKEM768",
          "SecP384r1MLKEM1024": "SecP384r1MLKEM1024"}  # name for TLS: for "speed"
ROUNDS, SECONDS = 3, 3


def main(name, program, path):
    program, work = os.path.abspath(program), tempfile.mkdtemp()
    path = os.path.abspath(path)
    os.chdir(work)
    encaps = {g: [] for g in GROUPS}
    for _ in range(ROUNDS):
        out = subprocess.run([program, "speed", "-seconds", str(SECONDS)] + list(GROUPS.values()), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             check=True).stdout.decode()
        for group, word in GROUPS.items():
            row = re.search(r"^\s*%s\s+[\d.]+s\s+[\d.]+s\s+[\d.]+s\s+[\d.]+\s+([\d.]+)\s+[\d.]+$" % re.escape(word), out, re.M)
            encaps[group].append(1e6 / float(row.group(1)))

    with open("c.cnf", "w") as f:
        f.write("[req]\ndistinguished_name = dn\n[dn]\n")
    subprocess.run([program, "req", "-config", "c.cnf", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=localhost", "-days", "2",
                    "-keyout", "key.pem", "-out", "cert.pem"], check=True, stderr=subprocess.DEVNULL)
    handshake = {g: [] for g in GROUPS}
    for _ in range(ROUNDS):
        for group in GROUPS:
            with open("client.cnf", "w") as f:
                f.write("openssl_conf = o\n[o]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = %s\n" % group)
            server = subprocess.Popen([program, "s_server", "-accept", "127.0.0.1:0", "-www", "-cert", "cert.pem", "-key", "key.pem", "-groups", group],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            port = next(line for line in server.stdout if line.startswith(b"ACCEPT")).split(b":")[-1].strip().decode()
            how = dict(stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=dict(os.environ, OPENSSL_CONF="client.cnf"))
            words = hello.trace(subprocess.run([program, "s_client", "-connect", "127.0.0.1:" + port, "-trace"], input=b"", **how).stdout.decode())
            if [hello.name(g) for g in words["shares"] + [words["group"]]] != [group, group] or words["retry"] or not words["done"]:
                sys.exit("%s was not used as planned: %s" % (group, words))
            out = subprocess.run([program, "s_time", "-connect", "127.0.0.1:" + port, "-new", "-time", str(SECONDS)], **how).stdout.decode()
            count = int(re.search(r"^(\d+) connections in ", out, re.M).group(1))
            server.terminate()
            used = os.wait4(server.pid, 0)[2]
            handshake[group].append(1e6 * (used.ru_utime + used.ru_stime) / count)
    with open("/proc/cpuinfo") as f:
        cpu = re.search(r"^model name\s*:\s*(.*)$", f.read(), re.M).group(1)
    with open(path, "a") as f:
        for group in GROUPS:
            row = {"build": name, "cpu": cpu, "group": group, "encaps": encaps[group], "handshake": handshake[group]}
            f.write(json.dumps(row) + "\n")
            print("SPEED %s %s: one encapsulation %.0f µs %s, one handshake of the server %.0f µs %s" % (
                name, group, statistics.median(encaps[group]), [round(x) for x in encaps[group]],
                statistics.median(handshake[group]), [round(x) for x in handshake[group]]))


if __name__ == "__main__":
    main(*sys.argv[1:4])
