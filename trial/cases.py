"""Who talks to whom. measure.py runs these cases, table.py wants an answer for every one of them.

A box is a container of Docker Hub, pinned by its digest. A client or server without a box runs on the machine itself.
{port} is filled in for every case. {old} is empty, or the option that allows TLS 1.2 at most, for clients that have one here.
"""
from collections import namedtuple

LISTS = {  # * = a key share is sent, ? = no error when it is unknown, / = the next tuple
    "A": "?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072",
    "B": "?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*secp384r1:?X448:?secp521r1 / ?*X25519:?secp256r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072",
    "C": "?*X25519MLKEM768:?SecP256r1MLKEM768:?curveSM2MLKEM768 / ?*secp384r1:?X25519:?secp256r1:?X448:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072",
    "D": "?*X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:?curveSM2MLKEM768 / ?*X25519:?secp256r1:?X448:?secp384r1:?secp521r1 / ?curveSM2 / ?ffdhe2048:?ffdhe3072",
}
ORDERS = ("client", "server")  # whose order counts between groups of one tuple: the client's (default), or the server's (-serverpref)

APT = ("export DEBIAN_FRONTEND=noninteractive; apt-get -qq -o Acquire::Retries=5 update >/dev/null; "
       "apt-get -qq -o Acquire::Retries=5 install -y --no-install-recommends %s >/tmp/apt.log 2>&1 || { tail -5 /tmp/apt.log; false; }")
GO = ("for p in client server; do mkdir /tmp/$p.d && cd /tmp/$p.d && cp /programs/$p.go . && go mod init trial 2>/dev/null && "
      "go mod edit -go=$(go env GOVERSION | sed 's/^go//') && CGO_ENABLED=0 go build -o /tmp/$p . || exit 1; done; cat go.mod")

BOXES = {
    "ubuntu-16.04": ("ubuntu:16.04@sha256:1f1a2d56de1d604801a9671f301190704c25d604a416f59e03c04f5c6ffee0d6", APT % "openssl nginx-core"),
    "ubuntu-20.04": ("ubuntu:20.04@sha256:8feb4d8ca5354def3d8fce243717141ce31e2c428701f6682bd2fafe15388214", APT % "openssl curl"),
    "ubuntu-22.04": ("ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f", APT % "openssl curl"),
    "ubuntu-24.04": ("ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09", APT % "openssl curl"),
    "ubuntu-26.04": ("ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd", APT % "openssl curl gnutls-bin"),
    "debian-11": ("debian:11-slim@sha256:e5b6442dd2e9684cf5e87d8338b5968f3b348636fc0be6d7850a381e3731a2bd",  # its packages are in the archive now
                  "sed -i 's/deb.debian.org/archive.debian.org/' /etc/apt/sources.list; " + APT % "openssl curl"),
    "debian-12": ("debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c", APT % "openssl curl gnutls-bin"),
    "debian-13": ("debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979",
                  APT % "openssl curl gnutls-bin libnss3-tools android-boringssl"),
    "alpine-3.25": ("alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e",
                    "apk add -q mbedtls3-utils wolfssl-dev gcc musl-dev && gcc -o /tmp/client /programs/client-wolfssl.c -lwolfssl"),
    "go-1.23.12": ("golang:1.23.12-alpine@sha256:383395b794dffa5b53012a212365d40c8e37109a626ca30d6151c8348d380b5f", GO),
    "go-1.24.13": ("golang:1.24.13-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191", GO),
    "go-1.26.11": ("golang:1.26.11-alpine@sha256:ecb67f987aa1a57794c91d19ade7ae0209f2f0f5496aaef9e6ae85ddf92d02ab", GO),
    "go-1.26.12": ("golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe", GO),
    "go-1.27.5": ("golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa", GO),
    "java-8": ("eclipse-temurin:8u514-b01-jre-noble@sha256:38b3e9d4502b41b7121d487d21d9ecaec97a785f3db956d5016234f621e9b72a", ""),
    "java-11": ("eclipse-temurin:11.0.33.1_1-jre-noble@sha256:f2b938d7433b93447f3382ab3b8944dead84eac8f007ac169d91a086ae7b5be4", ""),
    "java-17": ("eclipse-temurin:17.0.21.1_2-jre-noble@sha256:f6a19c1962bad247c71c7a265ea3bd4798a09791fd09b5b43ef91cca6c70902e", ""),
    "java-21": ("eclipse-temurin:21.0.13.1_2-jre-noble@sha256:24993b031606539deb2743c4623a63285995177fcabbf8f99378a241dddab5f7", ""),
    "java-25.0.4": ("eclipse-temurin:25.0.4.1_1-jre-noble@sha256:ce8543ddd3070ccbeaac2106a74c9387ddeb8d47a1c43348345715c1ef245c7f", ""),
    "java-25.0.5": ("eclipse-temurin:25.0.5.1_2-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb", ""),
    "java-27": ("eclipse-temurin:27.0.1.1_4-jre-resolute@sha256:76868e7c0f4a3fe21d1a86c2736fc2d0cf0e486b5164a0ca05e2c7044f9bbcab", ""),
    "node-18": ("node:18.20.8-bookworm-slim@sha256:f9ab18e354e6855ae56ef2b290dd225c1e51a564f87584b9bd21dd651838830e", ""),
    "node-20": ("node:20.20.2-bookworm-slim@sha256:2cf067cfed83d5ea958367df9f966191a942351a2df77d6f0193e162b5febfc0", ""),
    "node-22": ("node:22.24.0-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e", ""),
    "node-24": ("node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202", ""),
    "node-26": ("node:26.15.1-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214", ""),
    "python-3.9": ("python:3.9.25-slim-bookworm@sha256:a02e9c5406c416c504d6c9a1a306ff4080c3173f1008d192f953bd20382a2d5c", ""),
    "python-3.14": ("python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0", ""),
    "nginx-1.24.0": ("nginx:1.24.0-bullseye@sha256:f6daac2445b0ce70e64d77442ccf62839f3f1b4c24bf6746a857eff014e798c8", ""),
    "nginx-1.28.0": ("nginx:1.28.0-bookworm@sha256:552e7481ca93ffccd046aa658dbbed22caefbc09c66fa7cd247cbb90b8a5c609", ""),
    "nginx-1.30.9": ("nginx:1.30.9-trixie@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652", ""),
    "httpd-2.4.65": ("httpd:2.4.65-bookworm@sha256:fbc12199ccad031d8047e9c789d65aceee2d14f99ba90664cd3a3996867a5582", ""),
    "httpd-2.4.72": ("httpd:2.4.72-trixie@sha256:1d8c9f08f254f0c26dd44956602919754ee47cc82290f6ab57ea8b89ee9490fc", ""),
    "haproxy-2.8.15": ("haproxy:2.8.15-bookworm@sha256:76eaf6ffeebf5ef726281e49dfaa367ffab0f2e381f441ce72f83cbf080f5e1a", ""),
    "haproxy-3.4.11": ("haproxy:3.4.11-trixie@sha256:6dc3d03965d4288ff2633b36459c9f2cc45cf4cebe6bced46cf21d9ea02311ba", ""),
}

# name: also the first part of the case names.  job: the part of the workflow.  what: the words for the table.
# version, run: commands for a shell.  old: the option for TLS 1.2 at most, None when this client is only tried as it is.
Client = namedtuple("Client", "name job box what version run old")
Server = namedtuple("Server", "name job box what version run")

REQUEST = "printf 'GET / HTTP/1.0\\r\\n\\r\\n' | "
S_CLIENT = " s_client -connect localhost:{port} -servername localhost -ign_eof {old}"
CURL = "curl -k -s -S -o /dev/null {old} https://localhost:{port}/"
GNUTLS = REQUEST + "gnutls-cli --insecure {old} --port {port} localhost"
CLIENTS = []


def client(name, job, box, what, version, run, old=None):
    CLIENTS.append(Client(name, job, box, what, version, run, old))


# The packages of the distributions
client("openssl-1.0.2", "distributions", "ubuntu-16.04", "openssl of Ubuntu 16.04", "openssl version", REQUEST + "openssl" + S_CLIENT)
client("openssl-1.1.1", "distributions", "debian-11", "openssl of Debian 11", "openssl version", REQUEST + "openssl" + S_CLIENT, "-tls1_2")
client("openssl-3.0", "distributions", "debian-12", "openssl of Debian 12", "openssl version", REQUEST + "openssl" + S_CLIENT, "-tls1_2")
client("openssl-3.5", "distributions", "debian-13", "openssl of Debian 13", "openssl version", REQUEST + "openssl" + S_CLIENT, "-tls1_2")
for box in ("debian-11", "debian-12", "debian-13", "ubuntu-20.04", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"):
    client("curl-" + box, "distributions", box, "curl of " + box.replace("-", " ").title(), "curl --version | head -1", CURL)
client("gnutls-3.7", "distributions", "debian-12", "GnuTLS of Debian 12", "gnutls-cli --version | head -1", GNUTLS, "--priority NORMAL:-VERS-TLS1.3")
client("gnutls-3.8.9", "distributions", "debian-13", "GnuTLS of Debian 13", "gnutls-cli --version | head -1", GNUTLS)
client("gnutls-3.8-ubuntu-26.04", "distributions", "ubuntu-26.04", "GnuTLS of Ubuntu 26.04", "gnutls-cli --version | head -1", GNUTLS)
client("nss", "distributions", "debian-13", "NSS of Debian 13", "echo NSS $(dpkg-query -W -f '${Version}' libnss3-tools)",
       "tstclnt -D -o -Q -h localhost -p {port}")
client("boringssl-android-14", "distributions", "debian-13", "BoringSSL of Android 14, package of Debian 13",
       "echo BoringSSL $(dpkg-query -W -f '${Version}' android-boringssl)", REQUEST + "bssl-tool client -connect localhost:{port}")
client("mbedtls-3.6", "distributions", "alpine-3.25", "mbedTLS of Alpine 3.25", "ssl_client2 build_version=1",
       "ssl_client2 server_name=localhost server_port={port} auth_mode=none")
client("wolfssl", "distributions", "alpine-3.25", "wolfSSL of Alpine 3.25", "/tmp/client", "/tmp/client {port}")

# Clients whose groups are set by hand: those that pull request 34847 is made for, and the groups of Firefox 164 (nsNSSIOLayer.cpp)
for name, option in (("share-p384", "-groups *P-384:X25519:P-256"), ("share-mlkem1024", "-groups *SecP384r1MLKEM1024:X25519MLKEM768"),
                     ("shares-firefox-164", "-groups *X25519MLKEM768:*P-384:*X25519:P-256:P-521"),
                     ("tls1.2-p384-first", "-tls1_2 -groups P-384:X25519:P-256"), ("tls1.2-p521-first", "-tls1_2 -groups P-521:P-384:X25519:P-256")):
    client(name, "distributions", "debian-13", option, "openssl version", REQUEST + "openssl" + S_CLIENT + " " + option.replace("*", "\\*"))

# Programming languages
for v in ("1.23.12", "1.24.13", "1.26.11", "1.26.12", "1.27.5"):
    client("go-" + v, "languages", "go-" + v, "Go", "/tmp/client", "/tmp/client {port} {old}", "1.2" if v.startswith("1.26") else None)
client("go-1.27.5-tlsmlkem0", "languages", "go-1.27.5", "GODEBUG=tlsmlkem=0", "/tmp/client", "GODEBUG=tlsmlkem=0 /tmp/client {port}")
client("go-1.27.5-no256ecc", "languages", "go-1.27.5", "GODEBUG=tlskex=no256ecc", "/tmp/client", "GODEBUG=tlskex=no256ecc /tmp/client {port}")
for v in ("8", "11", "17", "21", "25.0.4", "25.0.5", "27"):
    client("java-" + v, "languages", "java-" + v, "Java", "java -cp /programs/classes Client", "java -cp /programs/classes Client {port} {old}",
           "1.2" if v in ("8", "11") else None)
for v in ("18", "20", "22", "24", "26"):
    client("node-" + v, "languages", "node-" + v, "Node.js", "node /programs/client.js", "node /programs/client.js {port}")
for v in ("3.9", "3.14"):
    client("python-" + v, "languages", "python-" + v, "Python", "python3 /programs/client.py", "python3 /programs/client.py {port}")

# Releases of OpenSSL that few distributions have, built from their archives, and three libraries in their newest version
for v in ("3.4.8", "3.6.5", "4.0.4", "4.1.1"):
    client("openssl-" + v, "openssl-" + v, None, "OpenSSL, built from the release", "$TOOLS/openssl version", REQUEST + "$TOOLS/openssl" + S_CLIENT)
client("boringssl", "libraries", None, "BoringSSL, built from the release", "cat $TOOLS/bssl.version",
       REQUEST + "$TOOLS/bssl client -connect localhost:{port}")
client("rustls-xh", "libraries", None, "rustls in the program xh", "$TOOLS/xh --version | head -1", "$TOOLS/xh --verify=no --ignore-stdin https://localhost:{port}/")
client("rustls", "libraries", None, "rustls, its example client", "cat $TOOLS/tlsclient-mio.version",
       "$TOOLS/tlsclient-mio --insecure --http --port {port} localhost")

# Browsers without a screen, each time with a new profile
client("chrome", "browsers", None, "Chrome on Linux", "google-chrome --version", "sh $PROGRAMS/chrome.sh {port}")
client("firefox", "browsers", None, "Firefox on Linux", "firefox --version 2>/dev/null | grep Firefox", "sh $PROGRAMS/firefox.sh {port}")
client("firefox-164", "browsers", None, "Firefox nightly on Linux", "$TOOLS/firefox-164/firefox --version 2>/dev/null | grep Firefox",
       "FIREFOX=$TOOLS/firefox-164/firefox sh $PROGRAMS/firefox.sh {port}")

# The TLS of the operating systems. Windows twice: with the order of curves that GitHub's image has, and with the default that Microsoft
# documents; programs/windows-default.ps1 shows the first and sets the second between the two jobs.
WINDOWS = [(v + s, "Windows Server %s, %s" % (v, words)) for v in ("2022", "2025") for s, words in (
    ("", "order of GitHub's image"), ("-default", "default order"))]
for v, words in WINDOWS:
    client("windows-%s-curl" % v, "windows-" + v, None, "curl.exe of " + words, "C:\\Windows\\System32\\curl.exe --version",
           "C:\\Windows\\System32\\curl.exe -k -s -S -o NUL {old} https://localhost:{port}/", "--tls-max 1.2")
    client("windows-%s-net" % v, "windows-" + v, None, ".NET on " + words,
           'pwsh -NoProfile -Command "[System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription"',
           'pwsh -NoProfile -Command "(Invoke-WebRequest -SkipCertificateCheck -Uri https://localhost:{port}/).StatusCode"')
for v in ("15", "26", "27"):
    client("macos-%s-curl" % v, "macos-" + v, None, "curl of macOS " + v, "/usr/bin/curl --version | head -1", "/usr/bin/" + CURL, "--tls-max 1.2")
    client("macos-%s-urlsession" % v, "macos-" + v, None, "URLSession of macOS " + v, "sw_vers -productVersion; uname -m",
           "$TOOLS/client-swift https://localhost:{port}/")

# Servers that our client talks to. {port} is the port they listen on, /conf holds nginx.conf, httpd.conf, haproxy.cfg, made by measure.py
SERVERS = []


def server(name, job, box, what, version, run):
    SERVERS.append(Server(name, job, box, what, version, run))


NGINX = ("nginx -V 2>&1 | sed -n '1p;/OpenSSL/p' | tr '\\n' ' '", "sed 's/PORT/{port}/;s/#groups/%s/' /conf/nginx.conf > /tmp/nginx.conf && nginx -c /tmp/nginx.conf")
server("nginx-1.10-openssl-1.0.2", "servers", "ubuntu-16.04", "nginx of Ubuntu 16.04", NGINX[0], NGINX[1] % "")
server("nginx-openssl-1.1.1", "servers", "nginx-1.24.0", "nginx", NGINX[0], NGINX[1] % "")
server("nginx-openssl-3.0", "servers", "nginx-1.28.0", "nginx", NGINX[0], NGINX[1] % "")
server("nginx-openssl-3.5", "servers", "nginx-1.30.9", "nginx", NGINX[0], NGINX[1] % "")
server("nginx-only-p384", "servers", "nginx-1.28.0", "nginx, ssl_ecdh_curve secp384r1", NGINX[0], NGINX[1] % "ssl_ecdh_curve secp384r1;")
server("nginx-without-p384", "servers", "nginx-1.28.0", "nginx, ssl_ecdh_curve X25519:prime256v1", NGINX[0], NGINX[1] % "ssl_ecdh_curve X25519:prime256v1;")
server("nginx-only-384-bit", "servers", "nginx-1.30.9", "nginx, ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1", NGINX[0],
       NGINX[1] % "ssl_ecdh_curve SecP384r1MLKEM1024:secp384r1;")
for v, ssl in (("2.4.65", "3.0"), ("2.4.72", "3.5")):
    server("httpd-openssl-" + ssl, "servers", "httpd-" + v, "Apache httpd", "httpd -v | head -1; dpkg-query -W -f '${Package} ${Version}\n' 'libssl3*'",
           "sed 's/PORT/{port}/' /conf/httpd.conf > /tmp/httpd.conf && exec httpd -D FOREGROUND -f /tmp/httpd.conf")
for v, ssl in (("2.8.15", "3.0"), ("3.4.11", "3.5")):
    server("haproxy-openssl-" + ssl, "servers", "haproxy-" + v, "HAProxy", "haproxy -vv | grep -E '^HAProxy version|^Running on (SSL|OpenSSL)' | cut -c1-90",
           "sed 's/PORT/{port}/' /conf/haproxy.cfg > /tmp/haproxy.cfg && exec haproxy -db -f /tmp/haproxy.cfg")
for v in ("1.23.12", "1.26.11", "1.26.12", "1.27.5"):
    server("go-" + v, "servers", "go-" + v, "Go", "/tmp/server", "exec /tmp/server {port} /certs/cert.pem /certs/key.pem")
for v in ("17", "21", "25.0.5"):
    server("java-" + v, "servers", "java-" + v, "Java", "java -cp /programs/classes Server", "exec java -cp /programs/classes Server {port} /certs/cert.p12 trial")
for v in ("18", "24"):
    server("node-" + v, "servers", "node-" + v, "Node.js", "node /programs/server.js", "exec node /programs/server.js {port} /certs/cert.pem /certs/key.pem")
for v, box in (("3.7", "debian-12"), ("3.8.9", "debian-13")):
    server("gnutls-" + v, "servers", box, "GnuTLS", "gnutls-serv --version | head -1",
           "exec gnutls-serv --http --quiet --port {port} --x509certfile /certs/cert.pem --x509keyfile /certs/key.pem")
for v, words in WINDOWS:
    server("windows-%s-net" % v, "windows-" + v, None, ".NET SslStream on " + words,
           'pwsh -NoProfile -Command "[System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription"',
           'pwsh -NoProfile -File "%PROGRAMS%\\server.ps1" SslStream {port} "%CERTS%\\cert.p12"')
    server("windows-%s-http-sys" % v, "windows-" + v, None, "http.sys on " + words, "ver",
           'pwsh -NoProfile -File "%PROGRAMS%\\server.ps1" HttpSys {port} "%CERTS%\\cert.p12"')


def planned():
    """The names of all cases: (job, name)."""
    out = []
    for c in CLIENTS:
        for old in (False, True) if c.old else (False,):
            out += [(c.job, "/".join(("client", c.name + ("-tls1.2" if old else ""), order, a))) for order in ORDERS for a in LISTS]
    for s in SERVERS:
        for old in (False, True):
            out += [(s.job, "/".join(("server", s.name + ("-tls1.2" if old else ""), a))) for a in LISTS]
    return out


if __name__ == "__main__":
    for job, case in planned():
        print(job, case)
