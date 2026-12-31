#!/usr/bin/env python3
"""ML-DSA signed tokens of a real authentik server, and what oauth2-proxy and nginx do with them.

For each signing key (RSA, P-256, ML-DSA-44, ML-DSA-65, ML-DSA-87):
  1. a user signs in to authentik; the ID token and the access token are measured and checked with OpenSSL
  2. the same user signs in to oauth2-proxy, the released image
  3. and to oauth2-proxy built from pull request 3644
  4. and once more with nginx in front, with its own buffer sizes and with larger ones

Every case has an expected result. The script ends with an error when a result is different or a case is missing.
It needs Python, docker and OpenSSL 3.5, and authentik from compose.yml. It prints no token, key or password.
"""
import base64
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

AUTHENTIK = "http://auth.test:9000"
PROXY = "http://app.test:4180"  # oauth2-proxy
NGINX = "http://app.test:8081"  # nginx in front of it, own defaults
NGINX_LARGER = "http://app.test:8082"  # the same with larger buffers
OWN_CLIENT = "http://client.test/callback"  # never opened, the script reads the code from the address

HERE = os.path.dirname(os.path.abspath(__file__))
NETWORK = "trial_default"  # made by compose.yml
RELEASED = "quay.io/oauth2-proxy/oauth2-proxy:v7.15.6@sha256:c3415e8660af553f5e18f5d90db050614c02493c0ac6260ac59442f6d9b12048"
NGINX_IMAGE = "docker.io/library/nginx:1.30.9@sha256:3365b0811db5367912f2591c660ec6b4ec3795f3a9e02f675104d1bd25bbb652"
BRANCH = os.environ["O2P_BRANCH"]  # the program built from pull request 3644

# name in authentik, name in the token
KEYS = [("rsa", "RS256"), ("ecdsa", "ES256"), ("mldsa44", "ML-DSA-44"), ("mldsa65", "ML-DSA-65"), ("mldsa87", "ML-DSA-87")]
# RFC 9964, table 1: bytes of the public key and of the signature; and the last number of the object identifier
MLDSA = {"ML-DSA-44": (1312, 2420, 17), "ML-DSA-65": (1952, 3309, 18), "ML-DSA-87": (2592, 4627, 19)}
REDIRECTS = (301, 302, 303, 307, 308)
NOT_YET = (OSError, http.client.HTTPException)  # what a program answers while it still starts
PLANNED = 6 + 5 * 5 + 3 + 5 + 3 + 3 + 5 * 9  # see the parts of main()

cases = []


class Stop(Exception):
    """The trial cannot go on."""


def want(name, expected, got, note=""):
    good = expected == got
    cases.append(good)
    print(f"{'ok ' if good else 'BAD'} {name}: {got}{'' if good else f', expected: {expected}'}{f' ({note})' if note else ''}", flush=True)


# ---- names ----

_lookup = socket.getaddrinfo
# every name that ends with .test means this machine
socket.getaddrinfo = lambda host, *rest, **more: _lookup("127.0.0.1" if str(host).endswith(".test") else host, *rest, **more)


# ---- a small browser ----


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_, **__):
        return None


class Browser:
    """Keeps cookies and follows a sign-in to its end. curl does not do here, it sends at most 8,190 bytes of cookies."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)
        self.cookie_line = 0  # bytes in the Cookie line of the last request
        self.callback_head = 0  # bytes of the whole header of oauth2-proxy's answer after the sign-in

    def ask(self, method, url, data=None, head=None):
        request = urllib.request.Request(url, data, head or {}, method=method)
        try:
            answer = self.opener.open(request, timeout=60)
        except urllib.error.HTTPError as error:
            answer = error
        body = answer.read()
        self.cookie_line = len(request.unredirected_hdrs.get("Cookie", ""))
        if urllib.parse.urlsplit(url).path == "/oauth2/callback":
            self.callback_head = len(f"HTTP/1.1 {answer.code} {answer.reason}\r\n\r\n") + sum(len(f"{k}: {v}\r\n") for k, v in answer.headers.items())
        return answer.code, answer.headers, body

    def ask_json(self, method, url, data=None):
        head = {"Accept": "application/json"}
        for cookie in self.jar:
            if cookie.name == "authentik_csrf":
                head["X-authentik-CSRF"] = cookie.value
        if data is not None:
            head["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        code, headers, body = self.ask(method, url, data, head)
        if code in REDIRECTS:
            return self.ask_json("GET", urllib.parse.urljoin(url, headers["Location"]))
        if code != 200:
            raise Stop(f"{method} {urllib.parse.urlsplit(url).path}: HTTP {code} {body[:300]!r}")
        return json.loads(body)

    def answer_flow(self, page):
        """Goes through a flow of authentik the way its page does, returns the address that comes after it."""
        parts = urllib.parse.urlsplit(page)
        steps = f"{AUTHENTIK}/api/v3/flows/executor/{parts.path.split('/')[3]}/?" + urllib.parse.urlencode({"query": parts.query})
        challenge = self.ask_json("GET", steps)
        for _ in range(12):
            kind = challenge.get("component")
            if challenge.get("response_errors"):
                raise Stop(f"{kind}: {json.dumps(challenge['response_errors'])[:300]}")
            if kind == "xak-flow-redirect":
                goal = urllib.parse.urljoin(steps, challenge["to"])
                if "/api/v3/flows/executor/" not in goal:
                    return goal
                challenge = self.ask_json("GET", goal)
                continue
            if kind == "ak-stage-identification":
                answer = {"uid_field": "akadmin"}
                if challenge.get("password_fields"):
                    answer["password"] = os.environ["ADMIN_WORD"]
            elif kind == "ak-stage-password":
                answer = {"password": os.environ["ADMIN_WORD"]}
            else:
                raise Stop(f"a step that this script does not know: {kind}")
            challenge = self.ask_json("POST", steps, {"component": kind, **answer})
        raise Stop("the sign-in did not end")

    def open(self, url, until=None):
        """Follows an address to its last page, or to an address that begins with `until`."""
        for _ in range(20):
            if until and url.startswith(until):
                return 302, url
            code, headers, _ = self.ask("GET", url)
            if code in REDIRECTS:
                url = urllib.parse.urljoin(url, headers["Location"])
            elif code == 200 and urllib.parse.urlsplit(url).path.startswith("/if/flow/"):
                url = self.answer_flow(url)
            else:
                return code, url
        raise Stop("more than 20 redirects")

    def forget_app(self):
        """Removes the cookies of oauth2-proxy, the session at authentik stays."""
        for cookie in list(self.jar):
            if cookie.domain == "app.test":
                self.jar.clear(cookie.domain, cookie.path, cookie.name)

    def sign_in(self, app):
        """Signs in to the application behind oauth2-proxy and says how it ended."""
        self.forget_app()
        code, url = self.open(app + "/")
        path = urllib.parse.urlsplit(url).path
        return "signed in" if (code, path) == (200, "/") else f"HTTP {code} at {path}"

    def session_cookies(self):
        return sum(c.domain == "app.test" and re.fullmatch(r"_oauth2_proxy(_\d+)?", c.name) is not None for c in self.jar)


# ---- authentik ----


def api(method, path, data=None):
    head = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": "Bearer " + os.environ["API_WORD"]}
    code, _, body = Browser().ask(method, AUTHENTIK + "/api/v3" + path, None if data is None else json.dumps(data).encode(), head)
    if code not in (200, 201):
        raise Stop(f"{method} {path}: HTTP {code} {body[:500]!r}")
    return json.loads(body)


FLOW = "/flows/instances/?slug="
SCOPE = "/propertymappings/provider/scope/?managed=goauthentik.io/providers/oauth2/scope-"
NEEDED = [FLOW + "default-authentication-flow", FLOW + "default-provider-authorization-implicit-consent", FLOW + "default-provider-invalidation-flow"]
NEEDED += [SCOPE + name for name in ("openid", "email", "profile")]


def wait_for_authentik():
    """After the first start the worker still has to load the default flows and scopes."""
    start, last = time.time(), ""
    while time.time() - start < 720:
        try:
            missing = [path for path in NEEDED if not api("GET", path)["results"]]
            if not any(brand["flow_authentication"] for brand in api("GET", "/core/brands/")["results"]):
                missing.append("a brand with a sign-in flow")
            if not missing:
                print(f"authentik is ready after {time.time() - start:.0f} seconds", flush=True)
                return
            last = "still missing: " + ", ".join(missing)
        except (*NOT_YET, ValueError, Stop) as error:
            last = str(error)[:200]
        time.sleep(4)
    raise Stop("authentik was not ready in 12 minutes, " + last)


def make_application(key, alg):
    """A key, a provider and an application, everything else as authentik sets it by itself."""
    find = lambda path: api("GET", path)["results"][0]["pk"]
    slug = "trial-" + alg.lower()
    pair = api("POST", "/crypto/certificatekeypairs/generate/", {"common_name": slug, "validity_days": 30, "alg": key})
    provider = api("POST", "/providers/oauth2/", {
        "name": slug,
        "authorization_flow": find(NEEDED[1]),
        "invalidation_flow": find(NEEDED[2]),
        "property_mappings": [find(path) for path in NEEDED[3:]],
        "client_type": "confidential",
        "client_secret": os.environ["OAUTH2_PROXY_CLIENT_SECRET"],
        "grant_types": ["authorization_code"],
        "signing_key": pair["pk"],
        "redirect_uris": [{"matching_mode": "strict", "url": url} for url in (OWN_CLIENT, PROXY + "/oauth2/callback", NGINX + "/oauth2/callback", NGINX_LARGER + "/oauth2/callback")],
    })
    api("POST", "/core/applications/", {"name": slug, "slug": slug, "provider": provider["pk"]})
    return slug, provider["client_id"]


def get_tokens(browser, client_id):
    """The ID token and the access token of the signed-in user, with the authorization code flow."""
    ask = {"response_type": "code", "client_id": client_id, "redirect_uri": OWN_CLIENT, "scope": "openid email profile", "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16)}
    _, end = browser.open(f"{AUTHENTIK}/application/o/authorize/?" + urllib.parse.urlencode(ask), until=OWN_CLIENT)
    back = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(end).query))
    if "code" not in back or back.get("state") != ask["state"]:
        raise Stop(f"no code after the sign-in, the last address was {end.split('?')[0]}, error: {back.get('error')}")
    form = {"grant_type": "authorization_code", "code": back["code"], "redirect_uri": OWN_CLIENT, "client_id": client_id, "client_secret": os.environ["OAUTH2_PROXY_CLIENT_SECRET"]}
    code, _, body = Browser().ask("POST", f"{AUTHENTIK}/application/o/token/", urllib.parse.urlencode(form).encode())
    if code != 200:
        raise Stop(f"no token: HTTP {code} {body[:300]!r}")
    answer = json.loads(body)
    return answer["id_token"], answer["access_token"]


# ---- signatures, checked with OpenSSL ----


def raw(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8 or 1, "big")
    return bytes([tag]) + (size if len(body) < 128 else bytes([128 + len(size)]) + size) + body


def number(value):
    value = value.lstrip(b"\0") or b"\0"
    return der(2, b"\0" + value if value[0] > 127 else value)


def public_key(jwk):
    """The published key (JWK) in the form that OpenSSL reads, put together here by hand."""
    if jwk["alg"] == "RS256":
        return der(0x30, bytes.fromhex("300d06092a864886f70d0101010500"), der(3, b"\0", der(0x30, number(raw(jwk["n"])), number(raw(jwk["e"])))))
    if jwk["alg"] == "ES256":
        return der(0x30, bytes.fromhex("301306072a8648ce3d020106082a8648ce3d030107"), der(3, b"\0\x04", raw(jwk["x"]), raw(jwk["y"])))
    return der(0x30, bytes.fromhex("300b06096086480165030403") + bytes([MLDSA[jwk["alg"]][2]]), der(3, b"\0", raw(jwk["pub"])))


def openssl(jwk, token):
    """Lets OpenSSL check the signature of a token with a published key."""
    text, signature = token.rsplit(".", 1)
    signature = raw(signature)
    if jwk["alg"] == "ES256":
        signature = der(0x30, number(signature[:32]), number(signature[32:]))
    with tempfile.TemporaryDirectory() as folder:
        key, message, sig = (os.path.join(folder, name) for name in ("key", "message", "sig"))
        for path, content in ((key, public_key(jwk)), (message, text.encode()), (sig, signature)):
            with open(path, "wb") as file:
                file.write(content)
        if jwk["alg"] in MLDSA:
            command = ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key, "-rawin", "-in", message, "-sigfile", sig]
        else:
            command = ["openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", key, "-signature", sig, message]
        run = subprocess.run(command, capture_output=True, text=True)
    said = run.stdout + run.stderr
    if run.returncode == 0 and re.search("Verified (Successfully|OK)", said):
        return "verified"
    if run.returncode == 1 and re.search("Verification failure", said, re.I):
        return "refused"
    return f"error {run.returncode}: {said.strip().splitlines()[:1]}"


def changed(token, part):
    """The same token with one other character in the middle of its claims (1) or of its signature (2)."""
    parts = token.split(".")
    middle = len(parts[part]) // 2
    parts[part] = parts[part][:middle] + ("A" if parts[part][middle] != "A" else "B") + parts[part][middle + 1 :]
    return ".".join(parts)


# ---- oauth2-proxy and nginx ----


def docker(*command):
    run = subprocess.run(["docker", *command], capture_output=True, text=True)
    return run.returncode, (run.stdout + run.stderr).strip()


def start(name, ready, *command):
    """Starts a container and waits until it answers."""
    docker("rm", "-f", name)
    code, said = docker("run", "-d", "--name", name, "--network", NETWORK, *command)
    if code:
        raise Stop(f"docker run {name}: {said[-300:]}")
    for _ in range(120):
        if docker("inspect", "-f", "{{.State.Running}}", name)[1] != "true":
            return "does not start"
        try:
            if Browser().ask("GET", ready)[0] == 200:
                return "started"
        except NOT_YET:
            pass
        time.sleep(0.25)
    return "no answer after 30 seconds"


def start_proxy(slug, client_id, *flags, branch=False):
    """oauth2-proxy for one application. The program of the pull request runs in the released image, in the place of the released one."""
    return start(
        "o2p", PROXY + "/ping", "-p", "127.0.0.1:4180:4180", "-e", "OAUTH2_PROXY_CLIENT_SECRET", "-e", "OAUTH2_PROXY_COOKIE_SECRET",
        *(["-v", BRANCH + ":/bin/oauth2-proxy:ro"] if branch else []), RELEASED,
        "--provider=oidc", f"--oidc-issuer-url={AUTHENTIK}/application/o/{slug}/", "--client-id=" + client_id,
        "--http-address=0.0.0.0:4180", "--upstream=static://200", "--email-domain=*", "--insecure-oidc-allow-unverified-email",
        "--cookie-secure=false", "--skip-provider-button", "--skip-jwt-bearer-tokens", *flags,
    )  # fmt: skip


def start_nginx():
    said = start("web", NGINX + "/ping", "-p", "127.0.0.1:8081:8081", "-p", "127.0.0.1:8082:8082", "-v", HERE + "/nginx.conf:/etc/nginx/conf.d/trial.conf:ro", NGINX_IMAGE)
    if said != "started":
        raise Stop(f"nginx: {said}, {docker('logs', '--tail', '5', 'web')[1]}")


def reason(name, pattern):
    """The last line in the log of a container that fits, without the values of addresses."""
    lines = [line.strip() for line in docker("logs", name)[1].splitlines() if re.search(pattern, line)]
    return re.sub(r"\?\S+", "?...", re.sub(r"^\[[^]]*\] \[[^]]*\] ", "", lines[-1]))[:300] if lines else "nothing in the log"


# ---- the trial ----


def check_the_checker():
    """OpenSSL and the keys put together above, tried with the three examples of RFC 9964 (6 cases)."""
    with open(HERE + "/rfc9964.json") as file:
        for example in json.load(file)["examples"]:
            want(f"{example['alg']}, example of RFC 9964, OpenSSL", "verified", openssl(example, example["jws"]))
            want(f"{example['alg']}, example of RFC 9964 with one changed character, OpenSSL", "refused", openssl(example, changed(example["jws"], 1)))


def check_tokens(alg, slug, tokens, row):
    """5 cases for each key, and one more for each ML-DSA key."""
    jwks = Browser().ask("GET", f"{AUTHENTIK}/application/o/{slug}/jwks/")[2]
    jwk = json.loads(jwks)["keys"][0]
    heads = [json.loads(raw(token.split(".")[0])) for token in tokens]
    want(f"{alg}, header of both tokens and published key", [alg] * 3, [head["alg"] for head in heads] + [jwk["alg"]], f"key set {len(jwks)} bytes, members {', '.join(sorted(jwk))}")
    if alg in MLDSA:
        form = (jwk["kty"], len(raw(jwk["pub"])), "priv" in jwk, len(raw(tokens[0].split(".")[2])))
        want(f"{alg}, form of RFC 9964: kty, bytes of pub, priv, bytes of the signature", ("AKP", MLDSA[alg][0], False, MLDSA[alg][1]), form)
    for name, token in zip(("ID token", "access token"), tokens):
        row[name] = len(token)
        want(f"{alg}, {name}, OpenSSL", "verified", openssl(jwk, token), f"{len(token)} bytes")
        want(f"{alg}, {name} with one changed character, OpenSSL", "refused", openssl(jwk, changed(token, 1)))
    row["claims"] = sorted(json.loads(raw(tokens[0].split(".")[1])))


def try_released(browser, alg, slug, client_id, row):
    """1 case for each key, and one more for each ML-DSA key."""
    started = start_proxy(slug, client_id)
    row["released"] = browser.sign_in(PROXY) if started == "started" else started
    good = alg not in MLDSA
    want(f"{alg}, oauth2-proxy 7.15.6, sign-in", "signed in" if good else "HTTP 500 at /oauth2/callback", row["released"], "" if good else reason("o2p", "[Ee]rror"))
    if alg in MLDSA:
        want(f"{alg}, oauth2-proxy 7.15.6 with --oidc-enabled-signing-alg={alg}", "does not start", start_proxy(slug, client_id, "--oidc-enabled-signing-alg=" + alg), reason("o2p", "invalid"))


def try_branch(browser, alg, slug, client_id, tokens, row):
    """9 cases for each key, and one more for each ML-DSA key."""
    if alg in MLDSA:
        started = start_proxy(slug, client_id, "--oidc-enabled-signing-alg=" + alg, branch=True)
        want(f"{alg}, pull request 3644 with --oidc-enabled-signing-alg={alg}, sign-in", "signed in", browser.sign_in(PROXY) if started == "started" else started)
    started = start_proxy(slug, client_id, branch=True)
    if started != "started":
        raise Stop(f"oauth2-proxy of the pull request: {started}, {reason('o2p', '.')}")
    start_nginx()
    row["branch"] = browser.sign_in(PROXY)
    code = browser.ask("GET", PROXY + "/oauth2/auth")[0]
    row["cookies"], row["cookie line"], row["answer"] = browser.session_cookies(), browser.cookie_line, browser.callback_head
    want(f"{alg}, pull request 3644, sign-in, then /oauth2/auth", ("signed in", 202), (row["branch"], code), f"{row['cookies']} session cookies, Cookie header {row['cookie line']} bytes, header of the answer that sets them {row['answer']} bytes")

    # nginx refuses a header line that is larger than one of its buffers (8k)
    fits = row["cookie line"] + len("Cookie: \r\n") <= 8192
    row["request"] = browser.ask("GET", NGINX + "/")[0]
    want(f"{alg}, a request with these cookies through nginx, own defaults", 200 if fits else 400, row["request"])
    want(f"{alg}, a request with these cookies through nginx, larger buffers", 200, browser.ask("GET", NGINX_LARGER + "/")[0])
    # and it takes the header of an answer only when it fits into one buffer (4k)
    row["nginx"] = browser.sign_in(NGINX)
    ends = ["signed in", "HTTP 502 at /oauth2/callback"]
    expected = ends[row["answer"] > 4096]
    if abs(row["answer"] - 4096) < 150 and row["nginx"] in ends:
        expected = row["nginx"]  # the size changes a little with every sign-in, so close to the limit both are right
    want(f"{alg}, sign-in through nginx, own defaults", expected, row["nginx"], "" if row["nginx"] == ends[0] else reason("web", r"\[error\]").split(", client:")[0])
    want(f"{alg}, sign-in through nginx, larger buffers", "signed in", browser.sign_in(NGINX_LARGER))

    bearer = lambda token: Browser().ask("GET", NGINX + "/", head={"Authorization": "Bearer " + token})[0]
    want(f"{alg}, ID token as bearer token through nginx, own defaults", 200, bearer(tokens[0]))
    want(f"{alg}, access token as bearer token through nginx, own defaults", 200, bearer(tokens[1]))
    want(f"{alg}, ID token with one changed character as bearer token: sent to the sign-in", 302, bearer(changed(tokens[0], 2)))

    started = start_proxy(slug, client_id, "--session-store-type=redis", "--redis-connection-url=redis://redis:6379", branch=True)
    if started != "started":
        raise Stop(f"oauth2-proxy with Redis: {started}, {reason('o2p', '.')}")
    start_nginx()
    ended = browser.sign_in(NGINX)
    browser.ask("GET", NGINX + "/")
    row["redis"] = browser.cookie_line
    want(f"{alg}, sessions in Redis, sign-in through nginx, own defaults", ("signed in", 1), (ended, browser.session_cookies()), f"Cookie header {row['redis']} bytes")


def table(rows):
    lines = [
        "| signing key | ID token | access token | oauth2-proxy 7.15.6 | pull request 3644 | session cookies | Cookie header | with Redis | nginx, own defaults: request | nginx, own defaults: sign-in |",
        "|---|---:|---:|---|---|---:|---:|---:|---|---|",
    ]
    for alg, r in rows.items():
        cells = [alg, *(f"{r[name]:,}" for name in ("ID token", "access token")), r["released"], r["branch"], str(r["cookies"]), f"{r['cookie line']:,}", f"{r['redis']:,}", f"HTTP {r['request']}", r["nginx"]]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main():
    rows, stopped = {}, None
    for image in (RELEASED, NGINX_IMAGE):
        docker("pull", "-q", image)
    print("openssl:", subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip())
    print("released:", docker("run", "--rm", RELEASED, "--version")[1])
    print("pull request 3644:", docker("run", "--rm", "-v", BRANCH + ":/bin/oauth2-proxy:ro", RELEASED, "--version")[1])
    print("nginx:", docker("run", "--rm", NGINX_IMAGE, "nginx", "-v")[1], flush=True)
    try:
        check_the_checker()
        wait_for_authentik()
        browser = Browser()
        for key, alg in KEYS:
            print(f"\n== {alg}", flush=True)
            row = {}
            slug, client_id = make_application(key, alg)
            tokens = get_tokens(browser, client_id)
            check_tokens(alg, slug, tokens, row)
            if key == "rsa":
                print("    claims in the ID token:", ", ".join(row["claims"]))
            try_released(browser, alg, slug, client_id, row)
            try_branch(browser, alg, slug, client_id, tokens, row)
            rows[alg] = row
    except (Stop, *NOT_YET, LookupError, ValueError) as error:
        stopped = f"{type(error).__name__}: {error}"
        print("STOPPED", stopped, flush=True)
    docker("rm", "-f", "o2p", "web")
    result = table(rows) + f"\n\nCases: {PLANNED} planned, {len(cases)} measured, {sum(cases)} as expected."
    print(f"\n{result}\n\nSUMMARY planned={PLANNED} measured={len(cases)} ok={sum(cases)} bad={len(cases) - sum(cases)}", flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as file:
            file.write(f"All sizes in bytes.\n\n{result}\n")
    sys.exit(0 if not stopped and all(cases) and len(cases) == PLANNED else 1)


if __name__ == "__main__":
    main()
