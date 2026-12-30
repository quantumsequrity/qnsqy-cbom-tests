#!/usr/bin/env python3
"""Which releases of etcd, etcdctl and kube-apiserver work with ML-DSA certificates?

versions.py BIN CERTS WORK

BIN    etcd-3.7.5/ as released, etcd-3.7.5-go1.27.5/ built by get.sh, kube-apiserver-1.38.0, and so on
CERTS  one folder for each algorithm, made by certs.sh
WORK   an empty folder

Each etcd runs as three members with client certificates required on both ports.
"Works" means: written through the first member, read from the third one's own copy.
Ends with 1 when a cell is missing or is not what is planned here.
"""
import concurrent.futures, json, os, pathlib, re, secrets, shutil, ssl, subprocess, sys, time, urllib.request

BIN, CERTS, WORK = (pathlib.Path(x).resolve() for x in sys.argv[1:4])
KINDS = ["ECDSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
ETCD = ["3.5.37", "3.6.18", "3.7.5"]
API = ["1.35.12", "1.36.8", "1.37.4", "1.38.0"]
NEW = "-go1.27.5"
if len(sys.argv) > 4:  # a smaller round: versions.py BIN CERTS WORK 3.7.5 1.38.0
    ETCD, API = ([x for x in a if x in sys.argv[4:]] for a in (ETCD, API))
REASON = re.compile(r'(?:tls|x509): [^"\\]*[^"\\\s]|context deadline exceeded')


def certs(kind, who):
    return CERTS / "ML-DSA-65" / who / "1-old" if kind == "ECDSA" else CERTS / kind / who / "4-new-only"


def reason(text):
    found = REASON.findall(text)
    return max(set(found), key=found.count)[:160] if found else "no reason in the log: " + text[-160:].replace("\n", " ")


class Cluster:
    """Three members of one build, all with one kind of certificate."""

    def __init__(self, build, kind, base, name="servers"):
        self.dir = WORK / name / f"{build}-{kind}"
        self.dir.mkdir(parents=True)
        self.client = [f"https://127.0.0.1:{base + i}" for i in range(3)]
        peer = [f"https://127.0.0.1:{base + 10 + i}" for i in range(3)]
        self.run = []
        for i in range(3):
            c = certs(kind, f"m{i + 1}")
            self.run.append(subprocess.Popen([
                BIN / build / "etcd", "--name", f"m{i + 1}", "--data-dir", self.dir / f"m{i + 1}",
                "--listen-client-urls", self.client[i], "--advertise-client-urls", self.client[i],
                "--listen-peer-urls", peer[i], "--initial-advertise-peer-urls", peer[i],
                "--initial-cluster", ",".join(f"m{k + 1}={p}" for k, p in enumerate(peer)),
                "--client-cert-auth", "--trusted-ca-file", c / "ca.pem", "--cert-file", c / "server.crt", "--key-file", c / "server.key",
                "--peer-client-cert-auth", "--peer-trusted-ca-file", c / "ca.pem", "--peer-cert-file", c / "peer.crt", "--peer-key-file", c / "peer.key",
            ], stdout=open(self.dir / f"m{i + 1}.log", "w"), stderr=subprocess.STDOUT))

    def log(self):
        return "".join((self.dir / f"m{i + 1}.log").read_text(errors="replace") for i in range(3))

    def stop(self):
        for p in self.run:
            p.terminate()
        for p in self.run:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        for i in range(3):  # each member has reserved more than 100 MB
            shutil.rmtree(self.dir / f"m{i + 1}", ignore_errors=True)


def etcdctl(build, kind, endpoint, *words):
    c = certs(kind, "client")
    r = subprocess.run([BIN / build / "etcdctl", "--endpoints", endpoint, "--cacert", c / "ca.pem", "--cert", c / "server.crt", "--key", c / "server.key",
                        "--dial-timeout", "4s", "--command-timeout", "4s", *words], capture_output=True, text=True, env={**os.environ, "ETCDCTL_API": "3"})
    return r.returncode, r.stdout, r.stderr


def round_trip(build, kind, cluster):
    """Writes through the first member and reads what the third one has itself."""
    word = secrets.token_hex(4)
    code, _, err = etcdctl(build, kind, cluster.client[0], "put", "trial", word)
    if code:
        return reason(err)
    for _ in range(20):
        code, out, err = etcdctl(build, kind, cluster.client[2], "get", "trial", "--consistency=s", "--print-value-only")
        if not code and out.strip() == word:
            return "works"
        time.sleep(0.2)
    return reason(err) if code else "the third member does not have the value"


def server(build, kind, base):
    cluster = Cluster(build, kind, base)
    try:
        for _ in range(20):
            if all(p.poll() is not None for p in cluster.run):
                return "does not start: " + reason(cluster.log())
            got = round_trip("etcd-3.7.5" + NEW, kind, cluster)
            if got == "works":
                return got
            time.sleep(0.5)
        return got
    finally:
        cluster.stop()


def apiserver(version, kind, cluster, port):
    """Starts kube-apiserver without a cluster around it and creates a ConfigMap."""
    d = WORK / f"kube-apiserver-{version}-{kind}"
    d.mkdir(mode=0o700)
    c, token = certs(kind, "apiserver"), secrets.token_hex(16)
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", d / "accounts.key"], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", d / "accounts.key", "-pubout", "-out", d / "accounts.pub"], check=True, capture_output=True)
    (d / "tokens.csv").write_text(f"{token},trial,trial,system:masters\n")
    log = d / "log"
    p = subprocess.Popen([
        BIN / f"kube-apiserver-{version}", "--etcd-servers", ",".join(cluster.client), "--etcd-prefix", f"/{version}",
        "--etcd-cafile", c / "ca.pem", "--etcd-certfile", c / "server.crt", "--etcd-keyfile", c / "server.key",
        "--bind-address", "127.0.0.1", "--advertise-address", "192.0.2.1", "--endpoint-reconciler-type", "none", "--secure-port", str(port), "--cert-dir", d,
        "--service-account-issuer", "https://localhost", "--service-account-key-file", d / "accounts.pub", "--service-account-signing-key-file", d / "accounts.key",
        "--service-cluster-ip-range", "10.0.0.0/24", "--token-auth-file", d / "tokens.csv", "--authorization-mode", "RBAC", "--disable-admission-plugins", "ServiceAccount",
    ], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    own = ssl.create_default_context()
    own.check_hostname, own.verify_mode = False, ssl.CERT_NONE  # its own certificate is not what is tried here
    try:
        for _ in range(60):
            if p.poll() is not None:
                break
            try:
                urllib.request.urlopen(urllib.request.Request(
                    f"https://127.0.0.1:{port}/api/v1/namespaces/default/configmaps", method="POST",
                    data=json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"generateName": "trial-"}}).encode(),
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"}), context=own, timeout=3)
                code, out, err = etcdctl("etcd-3.7.5" + NEW, kind, cluster.client[2], "get", f"/{version}/configmaps/default/trial-", "--prefix", "--keys-only")
                return "works" if f"/{version}/configmaps/default/trial-" in out else "its write is not in etcd"
            except OSError:
                time.sleep(1)
        return reason(log.read_text(errors="replace"))
    finally:
        p.kill()
        p.wait()


def go(path):
    return subprocess.run(["go", "version", path], capture_output=True, text=True, check=True).stdout.split()[-1]


def main():
    rows = [("etcd, three members", b, f"etcd-{v}{b}", v) for v in ETCD for b in ("", NEW)]
    rows += [("etcdctl", b, f"etcd-{v}{b}", v) for v in ETCD for b in ("", NEW)]
    rows += [("kube-apiserver", "", v, v) for v in API]
    got = {}
    for k, kind in enumerate(KINDS):
        for i, (what, _, build, v) in enumerate(r for r in rows if r[0].startswith("etcd,")):
            got[what, build, kind] = server(build, kind, 21000 + 100 * k + 20 * i)
        # All clients are tried against the newest release, built with Go 1.27.5.
        cluster = Cluster("etcd-3.7.5" + NEW, kind, 25000 + 100 * k, "clients")
        for _ in range(40):
            if round_trip("etcd-3.7.5" + NEW, kind, cluster) == "works":
                break
            time.sleep(0.5)
        for what, _, build, v in rows:
            if what == "etcdctl":
                got[what, build, kind] = round_trip(build, kind, cluster)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            jobs = {v: pool.submit(apiserver, v, kind, cluster, 26000 + 10 * k + i) for i, v in enumerate(API)}
            for v, job in jobs.items():
                got["kube-apiserver", v, kind] = job.result()
        cluster.stop()
    print("| | Version | Built with | " + " | ".join(KINDS) + " |\n|---|---|---|" + "---|" * len(KINDS))
    notes, wrong = [], []
    for what, b, build, v in rows:
        path = BIN / f"kube-apiserver-{v}" if what == "kube-apiserver" else BIN / build / ("etcdctl" if what == "etcdctl" else "etcd")
        toolchain = go(path)
        cells = []
        name = f"{what} {v}, {toolchain}"
        for kind in KINDS:
            r = got.get((what, build, kind), "not measured")
            planned = kind == "ECDSA" or toolchain.startswith("go1.27")
            if (r == "works") != planned or r == "not measured":
                wrong.append(f"{what} {build} {kind}: {r}")
            cells.append("works" if r == "works" else "no")
            if r != "works":
                notes.append(f"{name}, {kind}: `{r}`")
        print(f"| {what} | {v} | {toolchain}{'' if b else ', as released'} | " + " | ".join(cells) + " |")
    print(f"\n{len(got)} of {len(rows) * len(KINDS)} planned cells measured.\n")
    print("\n".join("- " + n for n in notes))
    if wrong or len(got) != len(rows) * len(KINDS):
        print("\nNOT AS PLANNED: " + "; ".join(wrong)[:1500])
        sys.exit(1)
    print("\nAll as planned.")


main()
