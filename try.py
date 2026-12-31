#!/usr/bin/env python3
"""try.py GROUP: starts one TLS server after the other on this machine and asks each one with OpenSSL (the truth) and with nuclei (the two templates).

A line for each case: "same" when a template says what is there, "DIFFERS" when it says something else, "NOT AS NAMED" when the setting of the case is not
really on. Ends with "planned N, measured N". Red when a case is missing, when a setting is not on, or when a difference is not the one that the table in
README.md names (EXPECTED below).
"""
import json, os, re, signal, socket, subprocess, sys, time
import ask

NAME = "tls.example.test"                       # stands in the hosts file as 127.0.0.1
W = os.getcwd()
IMAGES = json.load(open("images.json"))
CLIENT = "certs/client.crt"


def conf(name, text):
    os.makedirs("conf", exist_ok=True)
    with open("conf/" + name, "w") as f:
        f.write(text)
    return "conf/" + name


def docker(image, *cmd, entry=None):
    a = ["docker", "run", "--rm", "--name", "tls-try", "--network", "host", "-v", W + ":/w:ro", "-w", "/w"]
    return a + (["--entrypoint", entry] if entry else []) + [IMAGES[image], *cmd]


# ---- the servers: each function returns the command that starts it ----
def nginx(image):
    def start(port, certs=("p256",), version=None, curves=None, ciphers=None, dh=None, client=False, sni=False):
        s = ["listen 127.0.0.1:%d ssl;" % port, "server_name %s;" % NAME, 'return 200 "ok\\n";']
        for c in certs:
            s += ["ssl_certificate /w/certs/%s.crt;" % c, "ssl_certificate_key /w/certs/%s.key;" % c]
        s += ["ssl_protocols TLSv%s;" % version] if version else []
        s += ["ssl_ecdh_curve %s;" % curves] if curves else []
        s += ["ssl_ciphers %s;" % ciphers] if ciphers else []
        s += ["ssl_dhparam /w/certs/%s.pem;" % dh] if dh else []
        s += ["ssl_verify_client on;", "ssl_client_certificate /w/%s;" % CLIENT] if client else []
        first = "server { listen 127.0.0.1:%d ssl default_server; ssl_reject_handshake on; }\n" % port if sni else ""
        f = conf("nginx.conf", "pid /tmp/nginx.pid;\nevents {}\nhttp {\naccess_log off;\n%sserver {\n%s\n}\n}\n" % (first, "\n".join(s)))
        return docker(image, "nginx", "-c", "/w/" + f, "-g", "daemon off;")
    return start


def apache(port, certs=("p256",), version=None, groups=None, client=False):
    s = ["SSLEngine on"]
    for c in certs:
        s += ["SSLCertificateFile /w/certs/%s.crt" % c, "SSLCertificateKeyFile /w/certs/%s.key" % c]
    s += ["SSLOpenSSLConfCmd Groups %s" % groups] if groups else []
    s += ["SSLVerifyClient require", "SSLCACertificateFile /w/" + CLIENT] if client else []
    mods = "".join("LoadModule %s_module modules/mod_%s.so\n" % (m, m) for m in ("mpm_event", "authz_core", "unixd", "ssl"))
    f = conf("httpd.conf", 'ServerRoot "/usr/local/apache2"\nListen 127.0.0.1:%d\n%sServerName %s\nUser daemon\nGroup daemon\nPidFile /tmp/httpd.pid\n'
             "ErrorLog /proc/self/fd/2\n<VirtualHost 127.0.0.1:%d>\n%s\n</VirtualHost>\n" % (port, mods, NAME, port, "\n".join(s)))
    return docker("apache", "httpd", "-f", "/w/" + f, "-DFOREGROUND")


def haproxy(port, certs=("p256",), more=""):
    crt = " ".join("crt /w/certs/%s.pem" % c for c in certs)
    f = conf("haproxy.cfg", "defaults\n mode http\n timeout client 10s\n timeout connect 5s\n timeout server 5s\nfrontend f\n"
             " bind 127.0.0.1:%d ssl %s %s\n http-request return status 200\n" % (port, crt, more))
    return docker("haproxy", "-db", "-f", "/w/" + f, entry="haproxy")


def envoy(port, certs=("p256",), version=None, curves=None, client=False):
    kind = "type.googleapis.com/envoy.extensions."
    params = {}
    if version:
        params["tls_minimum_protocol_version"] = params["tls_maximum_protocol_version"] = "TLSv" + version.replace(".", "_")
    if curves:
        params["ecdh_curves"] = curves
    tls = {"tls_params": params, "tls_certificates": [{"certificate_chain": {"filename": "/w/certs/%s.crt" % c}, "private_key": {"filename": "/w/certs/%s.key" % c}} for c in certs]}
    if client:
        tls["validation_context"] = {"trusted_ca": {"filename": "/w/" + CLIENT}}
    chain = {"transport_socket": {"name": "tls", "typed_config": {"@type": kind + "transport_sockets.tls.v3.DownstreamTlsContext", "require_client_certificate": client, "common_tls_context": tls}},
             "filters": [{"name": "http", "typed_config": {"@type": kind + "filters.network.http_connection_manager.v3.HttpConnectionManager", "stat_prefix": "x",
                          "route_config": {"virtual_hosts": [{"name": "x", "domains": ["*"], "routes": [{"match": {"prefix": "/"}, "direct_response": {"status": 200, "body": {"inline_string": "ok"}}}]}]},
                          "http_filters": [{"name": "router", "typed_config": {"@type": kind + "filters.http.router.v3.Router"}}]}}]}
    f = conf("envoy.json", json.dumps({"static_resources": {"listeners": [{"name": "l", "address": {"socket_address": {"address": "127.0.0.1", "port_value": port}}, "filter_chains": [chain]}]}}))
    return docker("envoy", "-c", "/w/" + f, "-l", "warning", "--concurrency", "1", entry="envoy")


def caddy(port, certs=("p256",)):
    f = conf("Caddyfile", "{\n admin off\n auto_https off\n}\nhttps://%s:%d {\n bind 127.0.0.1\n tls /w/certs/%s.crt /w/certs/%s.key\n respond ok\n}\n" % (NAME, port, certs[0], certs[0]))
    return docker("caddy", "caddy", "run", "--config", "/w/" + f, "--adapter", "caddyfile")


def go(program):
    def start(port, certs=("p256",), *more):
        return [W + "/" + program, "-addr", "127.0.0.1:%d" % port, "-cert", ",".join(certs), *more]
    return start


def java(home):
    def start(port, certs=("p256",), version="-", client=False, options=()):
        return [os.environ[home] + "/bin/java", *options, "servers/Server.java", str(port), str(client).lower(), version, *["certs/%s.p12" % c for c in certs]]
    return start


def gnutls(image):
    def start(port, certs=("p256",), priority=None, dh=None, client=False):
        b = "/w/" if image else ""
        a = ["gnutls-serv", "-p", str(port), "--http"]
        for c in certs:
            a += ["--x509certfile", b + "certs/%s.crt" % c, "--x509keyfile", b + "certs/%s.key" % c]
        a += ["--priority", priority] if priority else []
        a += ["--dhparams", b + "certs/%s.pem" % dh] if dh else []
        a += ["--require-client-cert", "--x509cafile", b + CLIENT] if client else []
        return docker(image, *a) if image else a
    return start


def nss(port, certs=("p256",), *more):
    flag = {"rsa": "-n", "p256": "-e", "p384": "-e", "dsa": "-S"}
    a = ["selfserv", "-d", "sql:nssdb", "-p", str(port)]
    for c in certs:
        a += [flag[c], c]
    return a + list(more)


def mbedtls(folder):
    def start(port, certs=("p256",), *more):
        a = [folder + "/ssl_server2", "server_addr=127.0.0.1", "server_port=%d" % port]
        for i, c in enumerate(certs):
            n = "" if i == 0 else "2"
            a += ["crt_file%s=certs/%s.crt" % (n, c), "key_file%s=certs/%s.key" % (n, c)]
        return a + list(more)
    return start


def wolfssl(port, certs=("p256",), *more):
    return ["sh", "-c", 'cd wolfssl && exec examples/server/server "$@"', "server", "-p", str(port), "-i", "-x", "-d", "-c", W + "/certs/%s.crt" % certs[0], "-k", W + "/certs/%s.key" % certs[0], *more]


def rustls(port, certs=("p256",), setting="-"):
    return [W + "/rustls-server", str(port), certs[0], setting]


def windows(kind):
    def start(port, certs=("p256",), version=""):
        return ["pwsh", "-NoProfile", "-File", "servers/windows.ps1", "-Kind", kind, "-Port", str(port), "-Cert", certs[0], *(["-Version", version] if version else [])]
    return start


# ---- is the setting really on? each answer comes from OpenSSL ----
def on(setting, port, sni, t):
    ecdhe = ["-cipher", "ECDHE:!aNULL:@SECLEVEL=0"]
    def groups(g):
        return any(ask.s_client(port, sni, v, "-groups", g, *ecdhe) for v in t["versions"])
    if setting in ("1.2", "1.3"):
        return t["versions"] == [setting]
    if setting == "both":
        return t["versions"] == ["1.2", "1.3"]
    if setting == "mlkem":
        return groups("X25519MLKEM768") and not groups("X25519:P-256:P-384:P-521:X448")
    if setting == "p384":
        return groups("P-384") and not groups("X25519:P-256:P-521:X448")
    if setting == "ed25519":
        return any("certificate:Ed25519" in t[ask.CURVE][v] for v in t["versions"])
    if setting == "two":
        return all(ask.s_client(port, sni, v, "-sigalgs", s) for v in t["versions"] for s in (ask.ECDSA, "RSA-PSS+SHA256:RSA+SHA256"))
    if setting == "sni":
        return not any(ask.s_client(port, None, v) for v in ("1.2", "1.3")) and any(ask.s_client(port, NAME, v) for v in ("1.2", "1.3"))
    if setting == "client":
        return all("CertificateRequest" in ask.s_client(port, sni, v, "-msg") for v in t["versions"])
    if setting == "cookie":
        return ask.cookie(port, sni)
    if setting == "dsa":
        return "DSA-certificate" in t[ask.DH]["1.2"]
    if setting.startswith("dhe "):
        return setting[4:] in t["dhe"]
    if setting == "brainpool":
        return "key-exchange:brainpoolP256r1" in t[ask.CURVE]["1.2"]
    raise SystemExit("unknown setting " + setting)


# ---- the cases: group -> (server, what is special, settings to prove, start function, its arguments, asked by) ----
OLD, N11, N30, N35 = "nginx 1.10.3, OpenSSL 1.0.2 (Ubuntu 16.04)", "nginx 1.24.0, OpenSSL 1.1.1", "nginx 1.26.3, OpenSSL 3.0", "nginx 1.30.9, OpenSSL 3.5"
AP, HA, EN = "Apache 2.4.72, OpenSSL 3.5", "HAProxy 3.3, AWS-LC 4.0.0", "Envoy 1.40.2, BoringSSL"
DE, DR = "as it comes, P-256 certificate", "as it comes, RSA certificate"
RSA, EC2 = ("rsa",), ("rsa", "p256")
P384 = "TLS 1.2 only, P-384 certificate"
T13 = "TLS 1.3 only, %s certificate"
KIND = {"p256": "P-256", "rsa": "RSA", "p384": "P-384", "ed25519": "Ed25519"}
CASES = {
    "openssl": [
        (OLD, DR, [], nginx("nginx-old"), dict(certs=RSA)),
        (OLD, DE, [], nginx("nginx-old"), {}),
        (N11, DE, [], nginx("nginx-1.1.1"), {}),
        (N11, DR, [], nginx("nginx-1.1.1"), dict(certs=RSA)),
        (N11, "TLS 1.2 only", ["1.2"], nginx("nginx-1.1.1"), dict(version="1.2")),
        (N11, P384, ["1.2"], nginx("nginx-1.1.1"), dict(certs=("p384",), version="1.2")),
        (N11, "DHE with a 1024-bit group", ["dhe DHE 1024-bit"], nginx("nginx-1.1.1"), dict(certs=RSA, dh="dh1024", ciphers="HIGH:!aNULL:@SECLEVEL=0")),
        (N11, "DSA certificate", ["dsa"], nginx("nginx-1.1.1"), dict(certs=("dsa",), dh="ffdhe2048")),
        (N30, DE, [], nginx("nginx-3.0"), {}),
        (N30, DR, [], nginx("nginx-3.0"), dict(certs=RSA)),
        (N30, "P-384 only, P-384 certificate", ["p384", "both"], nginx("nginx-3.0"), dict(certs=("p384",), curves="secp384r1")),
        (N30, "RSA and P-256 certificates", ["two"], nginx("nginx-3.0"), dict(certs=EC2)),
        (N30, "DHE with ffdhe2048", ["dhe DHE 2048-bit"], nginx("nginx-3.0"), dict(certs=RSA, dh="ffdhe2048")),
        (N30, "DHE with 2048-bit FIPS 186 parameters", ["dhe DHE 2048-bit, not a safe prime"], nginx("nginx-3.0"), dict(certs=RSA, dh="fips186")),
        (N30, "DHE with RFC 5114 group 24", ["dhe IKE-group-24 2048-bit"], nginx("nginx-3.0"), dict(certs=RSA, dh="group24")),
        (N35, DE, [], nginx("nginx-3.5"), {}),
        (N35, DR, [], nginx("nginx-3.5"), dict(certs=RSA)),
        (N35, T13 % "P-256", ["1.3"], nginx("nginx-3.5"), dict(version="1.3")),
        (N35, "X25519MLKEM768 only", ["mlkem"], nginx("nginx-3.5"), dict(curves="X25519MLKEM768")),
        (N35, "Ed25519 certificate", ["ed25519"], nginx("nginx-3.5"), dict(certs=("ed25519",))),
        (N35, "needs SNI, asked by name", ["sni"], nginx("nginx-3.5"), dict(sni=True)),
        (N35, "needs SNI, asked by address", ["sni"], nginx("nginx-3.5"), dict(sni=True), "127.0.0.1"),
        (N35, "wants a client certificate", ["client"], nginx("nginx-3.5"), dict(client=True)),
        (N35, "X25519MLKEM768 and brainpoolP256r1", ["brainpool", "both"], nginx("nginx-3.5"), dict(certs=RSA, curves="X25519MLKEM768:brainpoolP256r1")),
        (AP, DE, [], apache, {}),
        (AP, DR, [], apache, dict(certs=RSA)),
        (AP, "RSA and P-256 certificates", ["two"], apache, dict(certs=EC2)),
        (AP, "P-384 only, P-384 certificate", ["p384"], apache, dict(certs=("p384",), groups="P-384")),
        (AP, "wants a client certificate", ["client"], apache, dict(client=True)),
    ],
    "go-java": [],
    "others": [
        (HA, DE, [], haproxy, {}),
        (HA, DR, [], haproxy, dict(certs=RSA)),
        (HA, "RSA and P-256 certificates", ["two"], haproxy, dict(certs=EC2)),
        (HA, P384, ["1.2"], haproxy, dict(certs=("p384",), more="ssl-max-ver TLSv1.2")),
        (HA, "X25519MLKEM768 only", ["mlkem"], haproxy, dict(more="curves X25519MLKEM768")),
        (HA, "needs SNI, asked by name", ["sni"], haproxy, dict(more="strict-sni")),
        (HA, "needs SNI, asked by address", ["sni"], haproxy, dict(more="strict-sni"), "127.0.0.1"),
        (HA, "wants a client certificate", ["client"], haproxy, dict(more="verify required ca-file /w/" + CLIENT)),
        (EN, DE, [], envoy, {}),
        (EN, DR, [], envoy, dict(certs=RSA)),
        (EN, P384, ["1.2"], envoy, dict(certs=("p384",), version="1.2")),
        (EN, T13 % "P-256", ["1.3"], envoy, dict(version="1.3")),
        (EN, "X25519MLKEM768 only", ["mlkem"], envoy, dict(curves=["X25519MLKEM768"])),
        (EN, "P-384 only, P-384 certificate", ["p384"], envoy, dict(certs=("p384",), curves=["P-384"])),
        (EN, "wants a client certificate", ["client"], envoy, dict(client=True)),
    ],
    "gnutls-nss": [],
    "built": [],
    "windows": [],
}
for v, home in (("1.26.12", "go1.26"), ("1.27.5", "go1.27")):
    s = "Go %s net/http" % v
    CASES["go-java"] += [(s, DE, [], go(home), {}), (s, DR, [], go(home), dict(certs=RSA))]
G26, G27 = "Go 1.26.12 net/http", "Go 1.27.5 net/http"
CASES["go-java"] += [
    (G26, "TLS 1.2 only", ["1.2"], go("go1.26"), (("p256",), "-version", "1.2")),
    (G26, P384, ["1.2"], go("go1.26"), (("p384",), "-version", "1.2")),
    (G26, "Ed25519 certificate", ["ed25519"], go("go1.26"), dict(certs=("ed25519",))),
    (G26, "wants a client certificate", ["client"], go("go1.26"), (("p256",), "-client")),
    (G27, T13 % "P-256", ["1.3"], go("go1.27"), (("p256",), "-version", "1.3")),
    (G27, "X25519MLKEM768 only", ["mlkem"], go("go1.27"), (("p256",), "-groups", "mlkem")),
    (G27, "P-384 only, P-384 certificate", ["p384"], go("go1.27"), (("p384",), "-groups", "p384")),
    (G27, "needs SNI, asked by name", ["sni"], go("go1.27"), (("p256",), "-sni", NAME)),
    ("Caddy 2.11.9", DE, [], caddy, {}),
    ("Caddy 2.11.9", DR, [], caddy, dict(certs=RSA)),
]
for v in ("17.0.21", "21.0.13", "25.0.5"):
    j = java("JAVA_HOME_%s_X64" % v[:2])
    CASES["go-java"] += [("Java " + v, DE, [], j, {}), ("Java " + v, DR, [], j, dict(certs=RSA))]
J17, J21, J25 = (java("JAVA_HOME_%s_X64" % n) for n in ("17", "21", "25"))
CASES["go-java"] += [
    ("Java 17.0.21", "TLS 1.2 only", ["1.2"], J17, dict(version="TLSv1.2")),
    ("Java 17.0.21", P384, ["1.2"], J17, dict(certs=("p384",), version="TLSv1.2")),
    ("Java 17.0.21", "DHE with a 1024-bit group", ["dhe DHE 1024-bit"], J17, dict(certs=RSA, options=("-Djdk.tls.ephemeralDHKeySize=1024",))),
    ("Java 17.0.21", "DSA certificate", ["dsa"], J17, dict(certs=("dsa",))),
    ("Java 21.0.13", T13 % "P-256", ["1.3"], J21, dict(version="TLSv1.3")),
    ("Java 21.0.13", "Ed25519 certificate", ["ed25519"], J21, dict(certs=("ed25519",))),
    ("Java 21.0.13", "wants a client certificate", ["client"], J21, dict(client=True)),
    ("Java 25.0.5", "P-384 only, P-384 certificate", ["p384"], J25, dict(certs=("p384",), options=("-Djdk.tls.namedGroups=secp384r1",))),
    ("Java 25.0.5", "RSA and P-256 certificates", ["two"], J25, dict(certs=EC2)),
]
G7, G8, NS = "GnuTLS 3.7.9", "GnuTLS 3.8.12", "NSS 3.120"
g7, g8 = gnutls("gnutls-3.7"), gnutls(None)
CASES["gnutls-nss"] = [
    (G7, DE, [], g7, {}),
    (G7, DR, [], g7, dict(certs=RSA)),
    (G7, "TLS 1.2 only", ["1.2"], g7, dict(priority="NORMAL:-VERS-ALL:+VERS-TLS1.2")),
    (G7, P384, ["1.2"], g7, dict(certs=("p384",), priority="NORMAL:-VERS-ALL:+VERS-TLS1.2")),
    (G7, "Ed25519 certificate", ["ed25519"], g7, dict(certs=("ed25519",))),
    (G7, "DHE with RFC 5114 group 24", ["dhe IKE-group-24 2048-bit"], g7, dict(certs=RSA, dh="group24")),
    (G7, "DHE with 2048-bit FIPS 186 parameters", ["dhe DHE 2048-bit, not a safe prime"], g7, dict(certs=RSA, dh="fips186")),
    (G7, "DSA certificate", ["dsa"], g7, dict(certs=("dsa",), priority="NORMAL:+DHE-DSS:+SIGN-DSA-SHA256:+SIGN-DSA-SHA1")),
    (G8, DE, [], g8, {}),
    (G8, DR, [], g8, dict(certs=RSA)),
    (G8, T13 % "P-256", ["1.3"], g8, dict(priority="NORMAL:-VERS-ALL:+VERS-TLS1.3")),
    (G8, "P-384 only, P-384 certificate", ["p384"], g8, dict(certs=("p384",), priority="NORMAL:-GROUP-ALL:+GROUP-SECP384R1")),
    (G8, "wants a client certificate", ["client"], g8, dict(client=True)),
    (NS, DE, ["cookie"], nss, {}),
    (NS, DR, ["cookie"], nss, dict(certs=RSA)),
    (NS, "RSA and P-256 certificates", ["two"], nss, dict(certs=EC2)),
    (NS, "TLS 1.2 only", ["1.2"], nss, (("p256",), "-V", "tls1.2:tls1.2")),
    (NS, P384, ["1.2"], nss, (("p384",), "-V", "tls1.2:tls1.2")),
    (NS, T13 % "P-256", ["1.3"], nss, (("p256",), "-V", "tls1.3:tls1.3")),
    (NS, "P-384 only, P-384 certificate", ["p384"], nss, (("p384",), "-I", "P384")),
    (NS, "wants a client certificate", ["client"], nss, (("p256",), "-r", "-r")),
]
M3, M4, WO, RU = "Mbed TLS 3.6.8", "Mbed TLS 4.3.0", "wolfSSL 5.9.6", "rustls 0.23.49"
m3, m4 = mbedtls("mbedtls-3.6.8/bin"), mbedtls("mbedtls-4.3.0/bin")
CASES["built"] = [
    (M3, DE, [], m3, {}),
    (M3, DR, [], m3, dict(certs=RSA)),
    (M3, "TLS 1.2 only", ["1.2"], m3, (("p256",), "max_version=tls12")),
    (M3, P384, ["1.2"], m3, (("p384",), "max_version=tls12")),
    (M3, T13 % "P-256", ["1.3"], m3, (("p256",), "min_version=tls13")),
    (M3, "P-384 only, P-384 certificate", ["p384"], m3, (("p384",), "groups=secp384r1")),
    (M3, "RSA and P-256 certificates", ["two"], m3, dict(certs=EC2)),
    (M4, DE, [], m4, {}),
    (M4, DR, [], m4, dict(certs=RSA)),
    (M4, "TLS 1.2 only", ["1.2"], m4, (("p256",), "max_version=tls12")),
    (M4, P384, ["1.2"], m4, (("p384",), "max_version=tls12")),
    (WO, DE, [], wolfssl, (("p256",), "-v", "d")),
    (WO, DR, [], wolfssl, (RSA, "-v", "d")),
    (WO, "TLS 1.2 only", ["1.2"], wolfssl, (("p256",), "-v", "3")),
    (WO, P384, ["1.2"], wolfssl, (("p384",), "-v", "3")),
    (WO, T13 % "P-256", ["1.3"], wolfssl, (("p256",), "-v", "4")),
    (WO, "cookie in the HelloRetryRequest", ["cookie"], wolfssl, (("p256",), "-v", "4", "-J")),
    (WO, "Ed25519 certificate", ["ed25519"], wolfssl, (("ed25519",), "-v", "d")),
    (RU, DE, [], rustls, {}),
    (RU, DR, [], rustls, dict(certs=RSA)),
    (RU, "TLS 1.2 only", ["1.2"], rustls, dict(setting="1.2")),
    (RU, P384, ["1.2"], rustls, dict(certs=("p384",), setting="1.2")),
    (RU, "X25519MLKEM768 only", ["mlkem"], rustls, dict(setting="mlkem")),
    (RU, "P-384 only, P-384 certificate", ["p384"], rustls, dict(certs=("p384",), setting="p384")),
    (RU, "Ed25519 certificate", ["ed25519"], rustls, dict(certs=("ed25519",))),
]
WIN = os.environ.get("WINDOWS", "Windows")
CASES["windows"] = [
    (WIN + ", SslStream", DE, [], windows("sslstream"), {}),
    (WIN + ", SslStream", DR, [], windows("sslstream"), dict(certs=RSA)),
    (WIN + ", SslStream", "TLS 1.2 only", ["1.2"], windows("sslstream"), dict(version="1.2")),
    (WIN + ", SslStream", P384, ["1.2"], windows("sslstream"), dict(certs=("p384",), version="1.2")),
    (WIN + ", SslStream", T13 % "P-256", ["1.3"], windows("sslstream"), dict(version="1.3")),
    (WIN + ", HTTP.sys (IIS)", DE, [], windows("httpsys"), {}),
    (WIN + ", HTTP.sys (IIS)", DR, [], windows("httpsys"), dict(certs=RSA)),
    (WIN + ", HTTP.sys (IIS)", "P-384 certificate", [], windows("httpsys"), dict(certs=("p384",))),
]
# TLS 1.3 encrypts the certificate, so the template has to find out in another way: the same setting with other certificates
def only13(group, server, start, kinds, args):
    CASES[group].extend((server, T13 % KIND[k], ["1.3"], start, args((k,))) for k in kinds)


only13("openssl", N35, nginx("nginx-3.5"), ("rsa", "p384", "ed25519"), lambda c: dict(certs=c, version="1.3"))
only13("openssl", N11, nginx("nginx-1.1.1"), ("p256",), lambda c: dict(certs=c, version="1.3"))
only13("go-java", G27, go("go1.27"), ("rsa", "p384", "ed25519"), lambda c: (c, "-version", "1.3"))
only13("go-java", "Java 21.0.13", J21, ("rsa", "p384", "ed25519"), lambda c: dict(certs=c, version="TLSv1.3"))
only13("go-java", "Java 17.0.21", J17, ("p256",), lambda c: dict(certs=c, version="TLSv1.3"))
only13("go-java", "Java 25.0.5", J25, ("p256",), lambda c: dict(certs=c, version="TLSv1.3"))
only13("others", HA, haproxy, ("p256", "rsa", "p384"), lambda c: dict(certs=c, more="ssl-min-ver TLSv1.3"))
only13("others", EN, envoy, ("rsa", "p384"), lambda c: dict(certs=c, version="1.3"))
only13("gnutls-nss", G8, g8, ("rsa", "p384", "ed25519"), lambda c: dict(certs=c, priority="NORMAL:-VERS-ALL:+VERS-TLS1.3"))
only13("gnutls-nss", NS, nss, ("rsa", "p384"), lambda c: (c, "-V", "tls1.3:tls1.3"))
only13("built", M3, m3, ("rsa", "p384"), lambda c: (c, "min_version=tls13"))
only13("built", M4, m4, ("p256",), lambda c: (c, "min_version=tls13"))
only13("built", WO, wolfssl, ("rsa", "p384", "ed25519"), lambda c: (c, "-v", "4"))
only13("built", RU, rustls, ("p256", "rsa", "p384", "ed25519"), lambda c: dict(certs=c, setting="1.3"))
only13("windows", WIN + ", SslStream", windows("sslstream"), ("rsa", "p384"), lambda c: dict(certs=c, version="1.3"))
# the differences that the table in README.md names; everything else has to be "same"
EXPECTED = json.load(open("expected.json")) if os.path.exists("expected.json") else {}


def is_open(port):
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


def stop(p):
    subprocess.run(["docker", "rm", "-f", "tls-try"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if os.name != "nt" and p.args[0] == "docker" else None
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    p.wait(30)


def differences(there, said, mlkem):
    """What the template says and what is there. mlkem: the ML-KEM groups of the server, for the curve template, whose result name depends on them."""
    says = {"DSA-certificate" if x.startswith("DSA-certificate") else x for x in said if not x.startswith(("matcher:", "post-quantum:"))}      # the number behind "DSA-certificate" is the cipher suite, no property of the server
    all_there = there["1.2"] | there["1.3"]
    r = ["not reported: %s (TLS %s)" % (x, ", ".join(v for v in ("1.2", "1.3") if x in there[v])) for x in all_there - says] + ["reported, not there: " + x for x in says - all_there]
    if says and mlkem is not None:
        right = "post-quantum-available" if mlkem else "no-post-quantum"
        r += ["result name is not " + right] if "matcher:" + right not in said else []
        r += ["reported, not there: " + x for x in said if x.startswith("post-quantum:") and x[13:] not in mlkem]
    return sorted(r)


def words(found):
    return " ".join(sorted(x.replace("key-exchange:", "").replace("certificate:", "cert=").replace("matcher:", "name=").replace("post-quantum:", "pq=") for x in found)) or "nothing"


def main(group):
    cases = CASES[group]
    only = sys.argv[2] if len(sys.argv) > 2 else ""
    os.makedirs("log", exist_ok=True)
    os.makedirs("results", exist_ok=True)
    results, bad, port = [], 0, 24000
    for i, c in enumerate(cases):
        server, special, settings, start, args = c[:5]
        host = c[5] if len(c) > 5 else NAME
        if only and only not in server + special:
            continue
        port += 1
        sni = NAME if host == NAME else None
        cmd = start(port, **args) if isinstance(args, dict) else start(port, *args)
        log = open("log/%s-%02d.txt" % (group, i), "w+", errors="replace")
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
        for _ in range(240):
            if is_open(port) or p.poll() is not None:
                break
            time.sleep(0.25)
        try:
            if not is_open(port):
                log.seek(0)
                print("NOT STARTED  %s | %s\n%s" % (server, special, "".join(log.readlines()[-12:])), flush=True)
                bad += 1
                continue
            t = ask.truth(port, sni)
            off = [s for s in settings if not on(s, port, sni, t)]
            if off or not (t["versions"] or host != NAME):
                print("NOT AS NAMED %s | %s: %s, TLS %s" % (server, special, off, t["versions"]), flush=True)
                bad += 1
            said, raw = ask.templates(host, port, "signed")
            changed, _ = ask.templates(host, port, "changed")
        finally:
            stop(p)
        for template in (ask.CURVE, ask.DH):
            if template not in said:
                print("NO ANSWER    %s | %s | %s\n%s" % (server, special, template, raw[-600:]), flush=True)
                bad += 1
                continue
            there = {v: t[template][v] for v in ("1.2", "1.3")}
            key = "%s | %s | %s" % (server, special, template)
            mlkem = t["mlkem"] if template == ask.CURVE else None
            now, then = differences(there, said[template], mlkem), differences(there, changed.get(template, {"no answer"}), mlkem)
            verdict = "DIFFERS" if now else "same"
            if EXPECTED.get(key, [[], []]) != [now, then]:
                bad += 1
            results.append(dict(group=group, server=server, special=special, template=template, versions=t["versions"], there={v: sorted(there[v]) for v in there}, dhe=t["dhe"], mlkem=t["mlkem"], hello_first=t["hello_first"], says=sorted(said[template]), differs=now, changed_says=sorted(changed.get(template, {"no answer"})), changed_differs=then))
            print("%-8s %s | %s | %s | there: 1.2 [%s] 1.3 [%s]%s | says: %s%s" % (verdict, server, special, "curves" if template == ask.CURVE else "dh-dsa", words(there["1.2"]), words(there["1.3"]),
                  " " + str(t["dhe"]) if template == ask.DH and t["dhe"] else " ML-KEM [%s]%s" % (" ".join(t["mlkem"]), ", ServerHello comes before the choice of a certificate" if t["hello_first"] else "") if template == ask.CURVE else "", words(said[template]), " | " + "; ".join(now) if now else ""), flush=True)
            if now or then:
                print("         with changed.patch: %s" % ("; ".join(then) or "same"), flush=True)
    with open("results/%s.json" % (os.environ.get("RESULT") or group), "w") as f:
        json.dump(dict(planned=2 * len(cases), results=results), f, indent=1)
    print("planned %d answers (%d cases, 2 templates), measured %d, different %d, not as described %d" % (2 * len(cases), len(cases), len(results), sum(1 for r in results if r["differs"]), bad))
    sys.exit(0 if bad == 0 and len(results) == 2 * len(cases) else 1)


if __name__ == "__main__":
    main(sys.argv[1])
