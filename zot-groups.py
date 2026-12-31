#!/usr/bin/env python3
"""zot behind TLS: which key exchange group does each client get?

usage: zot-groups.py FOLDER, with these programs in the folder:
  zot-list     pull request 4912 as it is, with its list of groups      zot-base  the commit before it
  zot-smaller  the same with the smaller change from the review         zot       a released zot, here as a client (sync)
  crane, oras, containerd, ctr  released clients                        hello     an image as a folder, to push and pull
The images DOCKER and SKOPEO come from the environment. curl, openssl, podman and a second docker are those of the machine.

Between client and zot stands a relay. It reads what is in clear text at the start of a TLS connection: the groups that the client
offers, the one that zot takes, and whether zot asked for a second ClientHello, which costs one more round trip.
The certificate is made new for each run. The host name zot.test must lead to 127.0.0.1.
"""
import json, os, re, select, socket, subprocess, sys, tempfile, threading, time

BIN = os.path.abspath(sys.argv[1])
DOCKER, SKOPEO = os.environ["DOCKER"], os.environ["SKOPEO"]
WORK = tempfile.mkdtemp(); os.chmod(WORK, 0o755)
CA = WORK + "/ca.crt"
CERTS = "/etc/docker/certs.d"                 # here the container programs look for the authority of a registry

HYBRID, P256HYBRID, P384 = "X25519MLKEM768", "SecP256r1MLKEM768", "P-384"
RETRY = ", extra round trip"
# What must come out:    no FIPS mode   FIPS mode, the list     FIPS mode, the smaller change
EXPECTED = {
    "crane":            (HYBRID,        P384 + RETRY,           HYBRID),
    "curl":             (HYBRID,        P384 + RETRY,           HYBRID),
    "oras":             (HYBRID,        P256HYBRID + RETRY,     HYBRID),
    "docker, machine":  (HYBRID,        P384 + RETRY,           HYBRID),
    "docker, image":    (HYBRID,        P256HYBRID + RETRY,     HYBRID),
    "containerd":       (HYBRID,        P256HYBRID + RETRY,     HYBRID),
    "podman, machine":  ("X25519",      P384 + RETRY,           P384 + RETRY),
    "podman, machine, GODEBUG=tlsmlkem=1": (HYBRID, P384 + RETRY, HYBRID),
    "skopeo, image":    (HYBRID,        P256HYBRID + RETRY,     HYBRID),
    "zot sync":         (HYBRID,        P256HYBRID + RETRY,     HYBRID),
    # controls: openssl with one group alone
    "only " + HYBRID:   (HYBRID,        "refused",              HYBRID),
    "only X25519":      ("X25519",      "refused",              "refused"),
}
SERVERS = [(version, mode) for mode in ("", "on", "only") for version in ("list", "smaller")]
PLANNED = 2 + len(SERVERS) * (len(EXPECTED) + 2)


# ---- the relay
GROUPS = {0x11EC: HYBRID, 0x11EB: P256HYBRID, 0x11ED: "SecP384r1MLKEM1024", 0x0202: "MLKEM1024", 0x0201: "MLKEM768",
          29: "X25519", 23: "P-256", 24: P384, 25: "P-521", 30: "X448", 256: "ffdhe2048", 257: "ffdhe3072"}
ASKS_AGAIN = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")  # RFC 8446, 4.1.3

def number(data): return int.from_bytes(data, "big")
def group(data): return GROUPS.get(number(data), hex(number(data)))

def messages(stream):
    """(type, body) of each complete handshake message in clear text. An alert is (0, body)."""
    found, flow = [], b""
    while len(stream) >= 5 and len(stream) >= 5 + number(stream[3:5]) and stream[0] in (20, 21, 22):
        kind, part, stream = stream[0], stream[5:5 + number(stream[3:5])], stream[5 + number(stream[3:5]):]
        if kind == 21: found.append((0, part))
        if kind == 22: flow += part
        while len(flow) >= 4 and len(flow) >= 4 + number(flow[1:4]):
            found.append((flow[0], flow[4:4 + number(flow[1:4])])); flow = flow[4 + number(flow[1:4]):]
    return found

def extension(body, at, wanted):
    end = at + 2 + number(body[at:at + 2]); at += 2
    while at < end:
        kind, size = number(body[at:at + 2]), number(body[at + 2:at + 4])
        if kind == wanted: return body[at + 4:at + 4 + size]
        at += 4 + size

def offer(body):                              # the groups of a ClientHello
    at = 34; at += 1 + body[at]; at += 2 + number(body[at:at + 2]); at += 1 + body[at]
    groups = extension(body, at, 10)[2:]
    return ", ".join(group(groups[i:i + 2]) for i in range(0, len(groups), 2) if number(groups[i:i + 2]) & 0x0F0F != 0x0A0A)

def answer(stream):                           # what the server said so far: a group, "refused" or nothing yet
    again = ""
    for kind, body in messages(stream):
        if kind == 0: return "refused"
        if kind == 2 and body[2:34] == ASKS_AGAIN: again = RETRY
        elif kind == 2:
            share = extension(body, 34 + 1 + body[34] + 3, 51)
            return (group(share[:2]) if share else "TLS 1.2") + again

class Relay:
    def __init__(self, port, target):
        self.target, self.seen = target, []
        self.listener = socket.create_server(("0.0.0.0", port), backlog=64)
        threading.Thread(target=self.wait, daemon=True).start()
    def wait(self):
        while True: threading.Thread(target=self.connection, args=(self.listener.accept()[0],), daemon=True).start()
    def connection(self, client):
        server = socket.create_connection(("127.0.0.1", self.target))
        other, start, noted = {client: server, server: client}, {client: b"", server: b""}, False
        try:
            while True:
                for source in select.select([client, server], [], [])[0]:
                    data = source.recv(65536)
                    if not noted:
                        start[source] += data
                        hellos = [body for kind, body in messages(start[client]) if kind == 1]
                        result = answer(start[server]) or (None if data else "refused")
                        if hellos and result: self.seen.append((offer(hellos[0]), result)); noted = True
                    if not data: return
                    other[source].sendall(data)
        except OSError: pass
        finally: client.close(); server.close()


# ---- servers and clients
def quiet(*command): subprocess.run(command, check=True, capture_output=True)

def certificate():
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2"]
    quiet("openssl", "req", "-x509", *ec, "-subj", "/CN=trial", "-keyout", WORK + "/ca.key", "-out", CA)
    quiet("openssl", "req", "-x509", *ec, "-subj", "/CN=zot.test", "-addext", "subjectAltName=DNS:zot.test", "-addext", "basicConstraints=critical,CA:FALSE",
          "-CA", CA, "-CAkey", WORK + "/ca.key", "-keyout", WORK + "/zot.key", "-out", WORK + "/zot.crt")

def serve(program, port, mode="", **more):    # starts a zot and waits until its port is open
    folder = f"{WORK}/{port}"; os.mkdir(folder)
    http = {"address": "127.0.0.1", "port": str(port)}
    if not more: http["tls"] = {"cert": WORK + "/zot.crt", "key": WORK + "/zot.key"}
    config = {"storage": {"rootDirectory": folder + "/data"}, "http": http, "log": {"level": "info"}, **more}
    with open(folder + "/config.json", "w") as f: json.dump(config, f)
    env = {**os.environ, "GODEBUG": "fips140=" + mode} if mode else os.environ
    started = subprocess.Popen([f"{BIN}/{program}", "serve", folder + "/config.json"], env=env, stdout=open(folder + "/log", "w"), stderr=subprocess.STDOUT)
    for _ in range(300):
        if started.poll() is not None: break
        try: socket.create_connection(("127.0.0.1", port), 1).close(); return started
        except OSError: time.sleep(0.2)
    sys.exit(f"{program} {mode} does not start:\n" + open(folder + "/log").read()[-3000:])

BOX = "zot-groups-"                           # containers in which another docker and a containerd run
def box(name, options, ready):
    subprocess.run(["docker", "run", "-d", "--privileged", "--name", BOX + name, "--add-host", "zot.test:host-gateway", "-v", f"{CERTS}:{CERTS}:ro", "-v", f"{BIN}:/w:ro", *options, DOCKER], stdout=subprocess.DEVNULL)
    for _ in range(60):
        if subprocess.run(["docker", "exec", BOX + name, *ready], capture_output=True).returncode == 0: return
        time.sleep(1)
    print(f"{name} does not start in its container, its last lines:", flush=True); subprocess.run(["docker", "logs", "--tail", "8", BOX + name])

def clients(port, mirror):
    host = f"zot.test:{port}"; image = host + "/hello:1"; certs = f"{CERTS}/{host}"
    one_group = ["openssl", "s_client", "-connect", host, "-CAfile", CA, "-groups"]
    return {
        "crane": ["env", "SSL_CERT_FILE=" + CA, BIN + "/crane", "push", BIN + "/hello", image],
        "curl": ["curl", "-fsSv", "-o", "/dev/null", "--cacert", CA, f"https://{host}/v2/hello/manifests/1"],
        "oras": [BIN + "/oras", "manifest", "fetch", "--ca-file", CA, image],
        "docker, machine": ["docker", "pull", image],
        "docker, image": ["docker", "exec", BOX + "docker", "docker", "pull", image],
        "containerd": ["docker", "exec", BOX + "containerd", "/w/ctr", "images", "pull", "--hosts-dir", CERTS, image],
        "podman, machine": ["podman", "pull", "--cert-dir", certs, image],
        "podman, machine, GODEBUG=tlsmlkem=1": ["env", "GODEBUG=tlsmlkem=1", "podman", "pull", "--cert-dir", certs, image],
        "skopeo, image": ["docker", "run", "--rm", "--add-host", "zot.test:host-gateway", "-v", f"{CERTS}:{CERTS}:ro", "--entrypoint", "skopeo", SKOPEO, "inspect", "--cert-dir", certs, "docker://" + image],
        "zot sync": ["curl", "-fsS", "-o", "/dev/null", f"http://127.0.0.1:{mirror}/v2/hello/manifests/1"],
        "only " + HYBRID: [*one_group, HYBRID],
        "only X25519": [*one_group, "X25519"],
    }

measured = good = 0
offers, table = {}, {}
def check(what, expected, got):
    global measured, good
    measured += 1; good += got == expected
    print(f"ok   {what}: {got}" if got == expected else f"BAD  {what}: expected '{expected}', got '{got}'", flush=True)

def run(relay, name, command):                # one client: what the relay saw, and whether the client did its work
    relay.seen = []
    try: done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as error: return f"not run: {error}", ""
    got = " and ".join(sorted({result for _, result in relay.seen})) or "no connection"
    for offered, _ in relay.seen: offers.setdefault(name, set()).add(offered)
    if done.returncode and got != "refused": got += f", but exit code {done.returncode}: " + " ".join((done.stderr or done.stdout).split())[-300:]
    return got, done.stderr


certificate()
quiet("sudo", "mkdir", "-p", CERTS)
box("docker", [], ["docker", "info"])
box("containerd", ["--tmpfs", "/var/lib/containerd", "--entrypoint", "/w/containerd"], ["/w/ctr", "version"])
print("== versions")
for name, command in {"crane": [BIN + "/crane", "version"], "curl": ["curl", "--version"], "oras": [BIN + "/oras", "version"], "openssl": ["openssl", "version"], "podman, machine": ["podman", "--version"],
                      "docker, machine": ["docker", "version", "--format", "{{.Server.Version}}, {{.Server.GoVersion}}"], "docker, image": ["docker", "exec", BOX + "docker", "docker", "version", "--format", "{{.Server.Version}}, {{.Server.GoVersion}}"],
                      "containerd": [BIN + "/containerd", "--version"], "skopeo, image": ["docker", "run", "--rm", "--entrypoint", "skopeo", SKOPEO, "--version"]}.items():
    done = subprocess.run(command, capture_output=True, text=True)
    print(f"{name}: {(done.stdout or done.stderr or 'nothing').splitlines()[0]}")

port = 20000
zot = serve("zot-base", port); base = Relay(port + 1, port)
print("\n== before the pull request, no FIPS mode")
check("control, only " + HYBRID, "refused", run(base, "control", clients(port + 1, 0)["only " + HYBRID])[0])
check("control, only X25519", "X25519", run(base, "control", clients(port + 1, 0)["only X25519"])[0])
zot.kill()

for version, mode in SERVERS:
    port += 10; host = f"zot.test:{port + 1}"
    print(f"\n== {'fips140=' + mode if mode else 'no FIPS mode'}, {'the list of the pull request' if version == 'list' else 'the smaller change'}")
    quiet("sudo", "mkdir", "-p", f"{CERTS}/{host}"); quiet("sudo", "cp", CA, f"{CERTS}/{host}/ca.crt")
    zot = serve("zot-" + version, port, mode); relay = Relay(port + 1, port)
    mirror = serve("zot", port + 2, extensions={"sync": {"enable": True, "registries": [{"urls": ["https://" + host], "onDemand": True, "tlsVerify": True, "certDir": f"{CERTS}/{host}", "content": [{"prefix": "**"}]}]}})
    check("zot's own words", "fips140 is currently enabled" if mode else "nothing about fips140",
          "fips140 is currently enabled" if "fips140 is currently enabled" in open(f"{WORK}/{port}/log").read() else "nothing about fips140")
    column = 0 if not mode else 1 if version == "list" else 2
    for name, command in clients(port + 1, port + 2).items():
        got, said = run(relay, name, command)
        check(name, EXPECTED[name][column], got); table.setdefault(name, []).append(got)
        if name == "curl":                    # curl names the group too, so the relay can be compared
            words = re.search(r"SSL connection using TLSv1\.3 / \S+ / (\S+)", said)
            check("  curl's own words", got.replace(RETRY, ""), {"secp384r1": P384, "x25519": "X25519"}.get(words[1], words[1]) if words else "nothing")
    zot.kill(); mirror.kill()

print("\n== what the clients offer")
for name, seen in offers.items():
    if not name.startswith(("only", "control")): print(f"{name}: {' | '.join(sorted(seen))}")
print("\n| client |" + "".join(f" {'fips140=' + mode if mode else 'no FIPS mode'}, {version} |" for version, mode in SERVERS) + "\n|" + "---|" * (len(SERVERS) + 1))
for name, row in table.items(): print(f"| {name} | " + " | ".join(row) + " |")
print(f"\nplanned {PLANNED}, measured {measured}, as expected {good}", flush=True)
os._exit(0 if measured == good == PLANNED else 1)
