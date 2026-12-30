#!/usr/bin/env python3
"""Starts Keycloak once and logs a user in through each directory server.

    drive.py WORK KEYCLOAK RUN [option for kc.sh ...]

WORK      folder with certs/ca.pem, env (two random passwords) and watch.jsonl
KEYCLOAK  unpacked distribution. JAVA_HOME and JAVA_OPTS_APPEND are used as they are.
RUN       name of this run, for the table

For each server and mode: the button "Test authentication", then a federation
provider, then a login on the login page of a realm that has no user of its own,
until the client holds a token. What the two sides agreed on comes from watch.py.
Results go to WORK/results.jsonl. Passwords and tokens are never printed.
"""
import html
import http.client
import json
import os
import pathlib
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.parse

work, home, run, options = pathlib.Path(sys.argv[1]).resolve(), pathlib.Path(sys.argv[2]).resolve(), sys.argv[3], sys.argv[4:]
here = pathlib.Path(__file__).resolve().parent
servers = json.loads((here / "servers.json").read_text())
env = dict(line.split("=", 1) for line in (work / "env").read_text().split())
admin_pw, back = secrets.token_hex(12), "http://localhost:1/back"
log = work / f"keycloak-{run}.log"


def call(method, path, body=None, form=None, token=None, cookies=None):
    """One request, no redirect is followed."""
    c = http.client.HTTPConnection("localhost", 8080, timeout=40)
    headers, data = {}, None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body), "application/json"
    if form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "Bearer " + token
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    c.request(method, path, data, headers)
    r = c.getresponse()
    text = r.read().decode("utf-8", "replace")
    if cookies is not None:
        for line in r.headers.get_all("Set-Cookie") or []:
            k, v = line.split(";", 1)[0].split("=", 1)
            cookies[k] = v
    c.close()
    return r.status, r.headers, text


def admin(method, path, body=None):
    _, _, text = call("POST", "/realms/master/protocol/openid-connect/token",
                      form={"client_id": "admin-cli", "grant_type": "password", "username": "admin", "password": admin_pw})
    return call(method, "/admin/realms" + path, body=body, token=json.loads(text)["access_token"])


def directory(name):
    """How a user of Keycloak would fill in the form for this server."""
    c = {"vendor": "other", "uuidLDAPAttribute": "entryUUID", "usernameLDAPAttribute": "uid", "rdnLDAPAttribute": "uid",
         "userObjectClasses": "inetOrgPerson", "usersDn": "ou=people,dc=example,dc=org",
         "bindDn": "cn=admin,dc=example,dc=org", "bindCredential": env["ADMIN_PW"]}
    password = env["USER_PW"]
    if name == "ds389":
        c.update(vendor="rhds", uuidLDAPAttribute="nsuniqueid", bindDn="cn=Directory Manager")
    if name.startswith("samba-ad"):
        c.update(vendor="ad", uuidLDAPAttribute="objectGUID", usernameLDAPAttribute="sAMAccountName", rdnLDAPAttribute="cn",
                 userObjectClasses="person, organizationalPerson, user", usersDn="CN=Users,DC=example,DC=org",
                 bindDn="CN=Administrator,CN=Users,DC=example,DC=org", bindCredential="Aa1-" + env["ADMIN_PW"])
        password = "Aa1-" + password
    return c, password


def login(password):
    """The authorization code flow, as a browser does it."""
    jar = {}
    query = urllib.parse.urlencode({"client_id": "trial", "response_type": "code", "scope": "openid", "redirect_uri": back, "state": "s"})
    status, _, page = call("GET", "/realms/trial/protocol/openid-connect/auth?" + query, cookies=jar)
    action = re.search(r'\baction="([^"]*login-actions/authenticate[^"]*)"', page)
    if not action:
        return f"no login page ({status})"
    u = urllib.parse.urlsplit(html.unescape(action.group(1)))
    status, headers, page = call("POST", f"{u.path}?{u.query}", form={"username": "alice", "password": password, "credentialId": ""}, cookies=jar)
    target = headers.get("Location", "")
    if status != 302 or not target.startswith(back):
        said = re.search(r'id="input-error[^"]*"[^>]*>(.*?)</', page, re.S) or re.search(r'class="[^"]*(?:kc-feedback-text|alert__title|instruction)[^"]*"[^>]*>(.*?)</', page, re.S)
        said = re.sub(r"<[^>]+>|\s+", " ", html.unescape(said.group(1))).strip() if said else urllib.parse.urlsplit(target).path
        return f"no ({status} {said})"[:160]
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(target).query)["code"][0]
    status, _, text = call("POST", "/realms/trial/protocol/openid-connect/token",
                           form={"grant_type": "authorization_code", "code": code, "client_id": "trial", "redirect_uri": back})
    return "yes" if status == 200 and json.loads(text).get("access_token") else f"no token ({status})"


def lines(path):
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []


def record(row):
    with open(work / "results.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")
    print(json.dumps(row), flush=True)


def measure(name, mode, realm_id):
    config, password = directory(name)
    port = servers[name][mode][0]
    url = f"{mode}://{name}:{port}"
    tls = "true" if mode == "ldap" else "false"
    seen, said = len(lines(work / "watch.jsonl")), len(lines(log))
    row = {"run": run, "server": name, "mode": "LDAPS" if mode == "ldaps" else "StartTLS"}
    status, _, text = admin("POST", "/trial/testLDAPConnection",
                            {"action": "testAuthentication", "connectionUrl": url, "useTruststoreSpi": "always", "startTls": tls, "authType": "simple",
                             "connectionTimeout": "10000", "bindDn": config["bindDn"], "bindCredential": config["bindCredential"]})
    row["test"] = "yes" if status == 204 else f"no ({status})"
    config.update(enabled="true", priority="0", editMode="READ_ONLY", importEnabled="true", syncRegistrations="false", authType="simple",
                  connectionUrl=url, startTls=tls, useTruststoreSpi="always", searchScope="1", connectionPooling="false", pagination="false",
                  cachePolicy="NO_CACHE", connectionTimeout="10000", readTimeout="10000", fullSyncPeriod="-1", changedSyncPeriod="-1",
                  batchSizeForSync="1000", allowKerberosAuthentication="false", trustEmail="true")
    status, headers, text = admin("POST", "/trial/components", {
        "name": name, "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider", "parentId": realm_id,
        "config": {k: [v] for k, v in config.items()}})
    if status != 201:
        row["login"] = f"no provider ({status} {text[:120]})"
    else:
        row["login"] = login(password)
        admin("DELETE", "/trial/components/" + headers["Location"].rsplit("/", 1)[1])
    time.sleep(0.6)
    wire = [json.loads(x) for x in lines(work / "watch.jsonl")[seen:]]
    wire = [w for w in wire if w["server"] == name and w["mode"] == mode]
    row["connections"] = sum("client_hello" in w for w in wire)
    row["refused"] = sum("error" in w for w in wire)
    row["agreed"] = sorted({" ".join(filter(None, [w.get("version"), w.get("group")])) if "suite" in w else "nothing" for w in wire})
    wire = [w for w in wire if "client_hello" in w]
    row["client_hello"] = sorted({w["client_hello"] for w in wire})
    row["pieces"] = sorted({w["pieces"] for w in wire})
    row["offered"] = sorted({",".join(w["groups"]) for w in wire})
    row["key_shares"] = sorted({",".join(w["key_shares"]) for w in wire})
    row["alerts"] = sorted({f"server {w['server_alert']}" for w in wire if "server_alert" in w} | {f"client {w['client_alert']}" for w in wire if "client_alert" in w})
    if row["login"] != "yes":
        row["said"] = sorted({m.group(0)[:200] for x in lines(log)[said:] if (m := re.search(r"(javax\.net\.ssl|javax\.naming)\.\w+Exception: .*", x))})[:3]
    record(row)


def main():
    e = dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME="admin", KC_BOOTSTRAP_ADMIN_PASSWORD=admin_pw)
    command = [str(home / "bin/kc.sh"), "start-dev", "--db=dev-mem", f"--truststore-paths={work / 'certs/ca.pem'}", *options]
    p = subprocess.Popen(command, stdout=open(log, "w"), stderr=subprocess.STDOUT, env=e, start_new_session=True)
    try:
        for _ in range(180):
            if p.poll() is not None:
                break
            try:
                if call("GET", "/realms/master")[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(1)
        said = [re.sub(r"\x1b\[[0-9;]*m", "", x) for x in lines(log)]
        for x in said:
            if re.search(r"Hybrid key exchange|hybrid TLS key exchange|namedGroups|started in", x):
                print(x[:400], flush=True)
        if p.poll() is not None:
            why = next((x for x in said if "none of the hybrid" in x), said[-1] if said else "")
            record({"run": run, "start": "no", "said": [re.sub(r"^.*?The '", "The '", why)[:330]]})
            return
        for method, path, body in [("POST", "", {"realm": "trial", "enabled": True, "sslRequired": "none"}),
                                   ("POST", "/trial/clients", {"clientId": "trial", "publicClient": True, "standardFlowEnabled": True, "redirectUris": [back]})]:
            status, _, text = admin(method, path, body)
            if status != 201:
                raise SystemExit(f"{path or 'realm'}: {status} {text[:200]}")
        realm_id = json.loads(admin("GET", "/trial")[2])["id"]
        for name in servers:
            for mode in ("ldaps", "ldap"):
                try:
                    measure(name, mode, realm_id)
                except Exception as x:  # the next rows still count, table.py reports this one as missing
                    print(f"{name}, {mode}: {type(x).__name__} {x}"[:300], flush=True)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGTERM)
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)


main()
