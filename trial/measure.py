#!/usr/bin/env python3
"""Runs the cases of one job of cases.py: measure.py JOB. Every case gives one line in the log and one line of JSON.
measure.py JOB NAME runs only the clients and servers whose name matches this regular expression.

Between client and server stands a relay on localhost that keeps every byte, and the OpenSSL side prints its own trace. The two are read
by two different readers (hello.py) and must say the same. A case without a trace is not a result.

  BIN    folder with openssl-A, openssl-B, openssl-C, openssl-D: the same program with the four lists
  OUT    folder for JOB.jsonl and the traces
  TOOLS  folder with the clients that were built or downloaded for this trial
  ENGINE docker (or podman)
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

import cases
import hello

WINDOWS = os.name == "nt"
HERE = os.path.dirname(os.path.abspath(__file__))
BIN, OUT = os.path.abspath(os.environ["BIN"]), os.path.abspath(os.environ["OUT"])
ENGINE = os.environ.get("ENGINE", "docker")
PROGRAMS = os.path.join(HERE, "programs")
WORK = tempfile.mkdtemp(prefix="trial-")
CERTS, CONF = os.path.join(WORK, "certs"), os.path.join(WORK, "conf")
os.environ.update(PROGRAMS=PROGRAMS, CERTS=CERTS, TOOLS=os.path.abspath(os.environ.get("TOOLS", "tools")))
REQUEST = b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"


def openssl(which):
    return os.path.join(BIN, "openssl-" + which + (".exe" if WINDOWS else ""))


def run(command, seconds=60, data=b""):
    """Exit code and output of a command, 'timeout' as the code when it took too long."""
    try:
        done = subprocess.run(command, shell=isinstance(command, str), input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=seconds)
        return done.returncode, done.stdout.decode("utf-8", "replace").strip()
    except subprocess.TimeoutExpired as late:
        return "timeout", (late.stdout or b"").decode("utf-8", "replace").strip()


# --------------------------------------------------------------------------- certificates and settings of the servers, new in every job

CONFIG = """[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
"""
NGINX = """events {}
http {
    access_log off;
    server {
        listen PORT ssl;
        server_name localhost;
        ssl_certificate /certs/cert.pem;
        ssl_certificate_key /certs/key.pem;
        #groups
        location / { return 200 "ok"; }
    }
}
"""
HTTPD = """ServerRoot /usr/local/apache2
ServerName localhost
Listen PORT
PidFile /tmp/httpd.pid
ErrorLog /tmp/httpd-error.log
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule unixd_module modules/mod_unixd.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule dir_module modules/mod_dir.so
LoadModule ssl_module modules/mod_ssl.so
User www-data
Group www-data
DocumentRoot /usr/local/apache2/htdocs
<VirtualHost *:PORT>
    SSLEngine on
    SSLCertificateFile /certs/cert.pem
    SSLCertificateKeyFile /certs/key.pem
</VirtualHost>
"""
HAPROXY = """defaults
    mode http
    timeout connect 5s
    timeout client 10s
    timeout server 10s
frontend trial
    bind :PORT ssl crt /certs/both.pem
    http-request return status 200 content-type text/plain string ok
"""


def write(folder, name, text):
    with open(os.path.join(folder, name), "w", newline="\n") as f:
        f.write(text)


def prepare():
    os.makedirs(CERTS)
    os.makedirs(CONF)
    os.makedirs(os.path.join(OUT, "traces"), exist_ok=True)
    os.chmod(WORK, 0o755)
    write(WORK, "openssl.cnf", CONFIG)
    write(CONF, "nginx.conf", NGINX)
    write(CONF, "httpd.conf", HTTPD)
    write(CONF, "haproxy.cfg", HAPROXY)
    os.environ["OPENSSL_CONF"] = os.path.join(WORK, "openssl.cnf")
    os.chdir(WORK)
    for line in ("req -x509 -newkey rsa:2048 -nodes -subj /CN=trial-ca -extensions ca -days 3 -keyout ca.key -out certs/ca.pem",
                 "req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout certs/key.pem -out leaf.csr",
                 "x509 -req -in leaf.csr -CA certs/ca.pem -CAkey ca.key -set_serial 2 -days 2 -sha256 -extfile openssl.cnf -extensions leaf -out certs/cert.pem",
                 "pkcs12 -export -name trial -inkey certs/key.pem -in certs/cert.pem -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256 "
                 "-passout pass:trial -out certs/cert.p12"):
        code, said = run([openssl("A")] + line.split())
        if code != 0:
            sys.exit("no certificate: " + said)
    with open("certs/both.pem", "w") as both:
        for part in ("certs/cert.pem", "certs/key.pem"):
            with open(part) as f:
                both.write(f.read())
    for f in os.listdir(CERTS):
        os.chmod(os.path.join(CERTS, f), 0o644)
    for a in cases.LISTS:
        with open(openssl(a), "rb") as f:
            found = {x.decode() for x in re.findall(rb"\?\*X25519MLKEM768:[ -~]*", f.read())}
        print("LIST %s: %s, %s" % (a, " and ".join(sorted(found)), run([openssl(a), "version"])[1]))
        if found != {cases.LISTS[a]}:
            sys.exit("this program does not have the list " + a)
    del os.environ["OPENSSL_CONF"]


# --------------------------------------------------------------------------- the relay

class Relay:
    """Listens on localhost. For every connection it asks for a way to the server, hands the bytes on and keeps them, in their order."""

    def __init__(self, connect):
        self.connect, self.connections, self.threads, self.lock = connect, [], [], threading.Lock()
        while True:
            first = socket.create_server(("127.0.0.1", 0))
            self.port, self.listeners = first.getsockname()[1], [first]
            try:                                 # some clients try ::1 first
                self.listeners.append(socket.create_server(("::1", self.port), family=socket.AF_INET6))
            except OSError as error:
                if "in use" in str(error):
                    first.close()
                    continue
            break
        for listener in self.listeners:
            threading.Thread(target=self.accept, args=(listener,), daemon=True).start()

    def accept(self, listener):
        while True:
            try:
                client = listener.accept()[0]
            except OSError:
                return
            connection = {"chunks": [], "sockets": [client], "trace": "", "note": ""}
            with self.lock:
                self.connections.append(connection)
                number = len(self.connections)
                thread = threading.Thread(target=self.serve, args=(client, connection, number), daemon=True)
                self.threads.append(thread)
            thread.start()

    def serve(self, client, connection, number):
        try:
            server, finish = self.connect(number)
        except Exception as error:               # the case then has no result and is reported as such
            connection["note"] = "no server: %r" % error
            client.close()
            return
        connection["sockets"].append(server)
        back = threading.Thread(target=self.pump, args=(server, client, False, connection), daemon=True)
        back.start()
        self.pump(client, server, True, connection)
        back.join()
        for s in (client, server):
            s.close()
        connection["trace"] = finish()

    @staticmethod
    def pump(source, target, from_client, connection):
        while True:
            try:
                data = source.recv(65536)
            except OSError:
                data = b""
            if not data:
                break
            connection["chunks"].append((from_client, data))
            try:
                target.sendall(data)
            except OSError:
                break
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        for listener in self.listeners:
            listener.close()
        end = time.time() + 4
        for thread in list(self.threads):
            thread.join(max(0.1, end - time.time()))
        for connection in self.connections:      # whoever still holds a connection loses it now
            for s in connection["sockets"]:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        for thread in list(self.threads):
            thread.join(10)


def our_server(which, order, path):
    """Every connection gets a server process of its own, which ends after it: so every trace is complete and belongs to one connection."""
    def connect(number):
        trace = path if number == 1 else path.replace(".txt", "-%d.txt" % number)
        command = [openssl(which), "s_server", "-accept", "127.0.0.1:0", "-naccept", "1", "-www", "-cert", os.path.join(CERTS, "cert.pem"),
                   "-key", os.path.join(CERTS, "key.pem"), "-trace", "-msgfile", trace] + (["-serverpref"] if order == "server" else [])
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        said, port = [], None
        for line in process.stdout:
            said.append(line.decode("utf-8", "replace"))
            if line.startswith(b"ACCEPT"):
                port = int(line.split(b":")[-1])
                break
        if port is None:
            raise RuntimeError("s_server: " + "".join(said))
        threading.Thread(target=lambda: said.extend(process.stdout), daemon=True).start()

        def finish():
            try:
                process.wait(8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            return read(trace)
        return socket.create_connection(("127.0.0.1", port)), finish
    return connect


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


# --------------------------------------------------------------------------- boxes

def start_box(box):
    """Starts the container and installs what it needs. The box stays until stop_box()."""
    image, setup = cases.BOXES[box]
    stop_box(box)
    code, said = run([ENGINE, "run", "-d", "--name", "trial-" + box, "--network", "host", "--entrypoint", "sh", "-v", PROGRAMS + ":/programs:ro",
                      "-v", CERTS + ":/certs:ro", "-v", CONF + ":/conf:ro", image, "-c", "sleep 36000"], 600)
    if code != 0:
        return "the box did not start: " + said
    if setup:
        code, said = run([ENGINE, "exec", "trial-" + box, "sh", "-c", setup], 600)
        print("   setup of %s: %s %s" % (box, code, said.replace("\n", " | ")[-600:]))
        if code != 0:
            return "setup of the box failed"
    return ""


def stop_box(box):
    run([ENGINE, "rm", "-f", "trial-" + box])


def inside(box, command):
    return [ENGINE, "exec", "-i", "trial-" + box, "sh", "-c", command] if box else command


def fill(command, port, old=""):
    return " ".join(command.replace("{port}", str(port)).replace("{old}", old).split("  "))


# --------------------------------------------------------------------------- cases

def report(out, case, who, which, order, version, image, relay, code, said, trace=None):
    """Compares wire and trace and writes the result down. True when there is one."""
    talks = []
    for number, connection in enumerate(relay.connections, 1):
        wire = hello.wire(connection["chunks"])
        if wire["hello"]:
            talks.append((number, wire, hello.trace(connection["trace"] if trace is None else trace)))
    if not talks or not talks[0][2]["hello"]:
        notes = [c["note"] for c in relay.connections if c["note"]]
        print("NOTHING %s: %d connections, exit %s, %s %s" % (case, len(relay.connections), code, said[-500:].replace("\n", " | "), notes))
        return False
    number, wire, words = talks[0]
    differ = hello.differences(wire, words)
    same = all(t[2][f] == words[f] for t in talks for f in ("shares", "retry", "group", "done"))
    result = {"case": case, "who": who.name, "what": who.what, "list": which, "order": order, "version": version, "image": image}
    result.update({f: words[f] for f in hello.FIELDS})
    result.update(first=wire["first"], trips=wire["trips"], done=words["done"], alert=words["alert"], exit=code, connections=len(talks),
                  same=same, differ=differ, said=said[-300:])
    for f in ("offered", "shares", "again"):
        result[f] = [hello.name(g) for g in result[f]]
    for f in ("retry", "group"):
        result[f] = hello.name(result[f])
    out.write(json.dumps(result) + "\n")
    out.flush()
    print("CASE %s: key shares %s | first message %s bytes | %s | %s | %s | %s%s%s" % (
        case, " ".join(result["shares"]) or "none", result["first"], "HelloRetryRequest for " + result["retry"] if result["retry"] else "no retry",
        "TLS %s, %s" % (result["tls"], result["group"]) if result["tls"] else "no ServerHello",
        "%s round trips" % result["trips"] if result["trips"] else "no data", "complete" if result["done"] else "NOT COMPLETE, " + str(result["alert"]),
        "" if code == 0 else " | exit %s: %s" % (code, said[-200:].replace("\n", " | ")),
        "".join(" | WIRE AND TRACE DIFFER: " + d for d in differ) + ("" if same else " | %d CONNECTIONS THAT DIFFER" % len(talks))))
    return True


def trace_path(case):
    return os.path.join(OUT, "traces", case.replace("/", "_") + ".txt")


def try_client(out, c):
    code, version = run(inside(c.box, c.version))
    version = version.splitlines()[0] if version else "exit %s" % code
    image = cases.BOXES[c.box][0] if c.box else ""
    print("CLIENT %s: %s, %s" % (c.name, c.what, version))
    for old in (False, True) if c.old else (False,):
        for order in cases.ORDERS:
            for which in cases.LISTS:
                case = "/".join(("client", c.name + ("-tls1.2" if old else ""), order, which))
                for _ in range(3):               # once more when nothing came at all, never because of what came
                    relay = Relay(our_server(which, order, trace_path(case)))
                    code, said = run(inside(c.box, fill(c.run, relay.port, c.old if old else "")), 60)
                    relay.close()
                    if report(out, case, c, which, order, version, image, relay, code, said):
                        break


def try_server(out, s, port):
    code, version = run(inside(s.box, s.version))
    image = cases.BOXES[s.box][0] if s.box else ""
    print("SERVER %s: %s, %s" % (s.name, s.what, version.replace("\n", ", ")))
    command, process = fill(s.run, port), None
    if s.box:
        run([ENGINE, "exec", "-d", "trial-" + s.box, "sh", "-c", "(" + command + ") > /tmp/server.log 2>&1"])
    else:
        log = open(os.path.join(WORK, s.name + ".log"), "wb")
        process = subprocess.Popen(command, shell=True, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            break
        except OSError:
            time.sleep(0.5)
    else:
        print("NOTHING %s: the server does not listen: %s" % (
            s.name, run(inside(s.box, "tail -20 /tmp/server.log"))[1] if s.box else read(os.path.join(WORK, s.name + ".log"))[-1500:]))

    def connect(number):
        return socket.create_connection(("127.0.0.1", port), 10), lambda: ""
    for old in (False, True):
        for which in cases.LISTS:
            case = "/".join(("server", s.name + ("-tls1.2" if old else ""), which))
            for _ in range(3):
                relay = Relay(connect)
                code, said = run([openssl(which), "s_client", "-connect", "localhost:%d" % relay.port, "-servername", "localhost", "-ign_eof", "-trace",
                                  "-msgfile", trace_path(case)] + (["-tls1_2"] if old else []), 30, REQUEST)
                relay.close()
                if report(out, case, s, which, "", version.replace("\n", ", "), image, relay, code, said, read(trace_path(case))):
                    break
    if process:
        run("taskkill /F /T /PID %d" % process.pid if WINDOWS else ["kill", str(process.pid)])


def main(job, only=""):
    prepare()
    clients, servers = ([x for x in some if x.job == job and re.search(only, x.name)] for some in (cases.CLIENTS, cases.SERVERS))
    if not clients and not servers:
        sys.exit("no such job: " + job)
    with open(os.path.join(OUT, job + ".jsonl"), "w") as out:
        for box in dict.fromkeys(x.box for x in clients + servers):
            wrong = start_box(box) if box else ""
            if wrong:
                print("NOTHING from box %s: %s" % (box, wrong))
            else:
                for c in clients:
                    if c.box == box:
                        try_client(out, c)
                for s in servers:
                    if s.box == box:
                        try_server(out, s, 8400 + servers.index(s))
            if box:
                stop_box(box)
                if os.environ.get("CLEAR"):      # room on the disk of the machine
                    run([ENGINE, "rmi", "-f", cases.BOXES[box][0]])
            sys.stdout.flush()
    shutil.rmtree(WORK, ignore_errors=True)
    want = {case for j, case in cases.planned() if j == job and re.search(only, case.split("/")[1])}
    with open(os.path.join(OUT, job + ".jsonl")) as f:
        got = {json.loads(line)["case"] for line in f}
    print("SUMMARY %s planned=%d measured=%d" % (job, len(want), len(want & got)))
    for case in sorted(want - got):
        print("MISSING " + case)
    if want - got:
        sys.exit(1)


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    main(*sys.argv[1:3])
