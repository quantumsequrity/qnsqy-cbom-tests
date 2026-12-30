#!/usr/bin/env python3
"""Drives one Nexterm over its web API, with the Python standard library only.

try.py run BASE NAME CASES.json SECRETS OUT.json [REPEAT [LOGIN]]  one account, one entry for each SSH server, each host key accepted
                                                                   once, then a command three times (REPEAT times where the case says so)
try.py again BASE NAME CASES.json SECRETS OUT.json FIRST.json      another image on the data of the run FIRST.json: the same entries, no question answered
try.py engine BASE SECRETS                                         for a server image without an engine: the account (LOGIN = SECRETS/engine-login)
                                                                   and the token of a separate engine (SECRETS/engine-token)
try.py table OUT.json ...                                          the results side by side, as Markdown

SECRETS is a folder with files like `password` and `key`, made for this run only. Nothing of them is printed."""
import base64, concurrent.futures, json, pathlib, secrets, socket, sys, time, urllib.error, urllib.parse, urllib.request


class Nexterm:
    def __init__(self, base): self.base, self.token = base, None

    def call(self, method, path, body=None, wait=90):
        head = {'Content-Type': 'application/json', 'User-Agent': 'nexterm-test'}
        if self.token: head['Authorization'] = 'Bearer ' + self.token
        request = urllib.request.Request(self.base + path, method=method, headers=head, data=None if body is None else json.dumps(body).encode())
        try:
            with urllib.request.urlopen(request, timeout=wait) as answer: code, raw = answer.status, answer.read()
        except urllib.error.HTTPError as e: code, raw = e.code, e.read()
        except OSError as e: return 0, {'error': str(e)}
        try: return code, json.loads(raw)
        except ValueError: return code, raw

    def version(self):
        for _ in range(120):
            code, d = self.call('GET', '/api/service/version', wait=5)
            if code == 200: return d
            time.sleep(1)
        sys.exit('the web server does not answer')

    def start(self):
        version = self.version()
        name, password = 'tester', secrets.token_hex(12)
        print('register', self.call('POST', '/api/accounts/register', {'username': name, 'password': password, 'firstName': 'Test', 'lastName': 'Run'})[0])
        code, d = self.call('POST', '/api/auth/login', {'username': name, 'password': password})
        self.token = d.get('token') if isinstance(d, dict) else None
        if not self.token: sys.exit(f'no login: {code} {d}')
        return version

    def new(self, what, body):
        code, d = self.call('PUT', '/api/' + what, body)
        if not isinstance(d, dict) or 'id' not in d: sys.exit(f'{what}: {code} {str(d)[:300]}')
        return d['id']

    def command(self, entry):
        code, d = self.call('POST', f'/api/connections/{entry}/exec', {'command': 'echo hello'})
        return d if isinstance(d, dict) else {'errorMessage': f'{code} {str(d)[:200]}'}

    def trust(self, entry, identity, fingerprint):
        """What a person does with the question "do you trust this host key?": yes."""
        code, d = self.call('POST', '/api/connections', {'entryId': entry, 'identityId': identity, 'trustPrompt': True})
        if 'sessionId' not in d: return f'no session: {code} {str(d)[:200]}'
        path = '/api/connections/' + d['sessionId']
        for _ in range(60):
            code, d = self.call('POST', path + '/trust', {'fingerprint': fingerprint, 'accept': True})
            if code == 200: break
            time.sleep(0.5)
        self.call('DELETE', path)
        return 'trusted' if code == 200 else f'not trusted: {code} {str(d)[:200]}'

    def websocket(self, path, query):
        host, port = self.base.split('//')[1].split(':')
        ws = socket.create_connection((host, int(port)), timeout=60)
        ws.sendall((f'GET {path}?{query} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                    f'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(secrets.token_bytes(16)).decode()}\r\n\r\n').encode())
        return ws

    def terminal(self, entry, identity):
        """Opens a terminal over the web socket of the web page, waits for the prompt and types a calculation."""
        code, d = self.call('POST', '/api/connections', {'entryId': entry, 'identityId': identity})
        if 'sessionId' not in d: return f'no session: {code} {str(d)[:200]}'
        ws, seen, typed, end = self.websocket('/api/ws/term', urllib.parse.urlencode({'sessionToken': self.token, 'sessionId': d['sessionId']})), b'', False, time.time() + 45

        def send(text):
            raw, mask = text.encode(), secrets.token_bytes(4)
            ws.sendall(bytes([0x81, 0x80 | len(raw)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(raw)))

        ws.settimeout(1)
        while b'7006652' not in seen and time.time() < end:
            try: chunk = ws.recv(65536)
            except TimeoutError: chunk = None
            if chunk == b'': break
            seen += chunk or b''
            if not typed and b'~$ ' in seen: send('\x01120,40'); send('expr 1234 \\* 5678\r'); typed = True
        ws.close()
        self.call('DELETE', '/api/connections/' + d['sessionId'])
        return 'works' if b'7006652' in seen else f'no answer, the last bytes: {seen[-160:]!r}'

    def file(self, entry, identity, path):
        code, d = self.call('POST', '/api/connections', {'entryId': entry, 'identityId': identity, 'type': 'sftp'})
        if 'sessionId' not in d: return f'no session: {code} {str(d)[:200]}'
        query = urllib.parse.urlencode({'sessionToken': self.token, 'sessionId': d['sessionId']})
        # The browser opens a web socket first, and the server then starts SFTP. It stays open while the file is read.
        ws = self.websocket('/api/ws/sftp', query)
        for _ in range(30):
            code, raw = self.call('GET', '/api/entries/sftp/?' + query + '&path=' + urllib.parse.quote(path))
            if code == 200: break
            time.sleep(1)
        ws.close()
        self.call('DELETE', '/api/connections/' + d['sessionId'])
        return raw if code == 200 else f'{code} {str(raw)[:200]}'


NUMBERS = ''.join(f'{i}\n' for i in range(1, 2000001)).encode()   # what servers/start.sh wrote with seq


def good(d): return bool(d.get('success')) and d.get('stdout', '').strip() == 'hello'


def engine(base, folder):
    folder, n = pathlib.Path(folder), Nexterm(base)
    print('version', n.start())
    code, d = n.call('PUT', '/api/engines', {'name': 'separate engine'})
    if 'registrationToken' not in d: sys.exit(f'no engine: {code}')
    (folder / 'engine-login').write_text(n.token)
    (folder / 'engine-token').write_text(d['registrationToken'])


def run(base, name, cases, folder, out, repeat=0, login=None):
    folder, n = pathlib.Path(folder), Nexterm(base)
    if login: n.token = pathlib.Path(login).read_text()
    print('version', n.version() if login else n.start())
    who = {'password': n.new('identities', {'name': 'with a password', 'username': 'tester', 'type': 'password', 'password': (folder / 'password').read_text().strip()}),
           'key': n.new('identities', {'name': 'with a key', 'username': 'tester', 'type': 'ssh', 'sshKey': (folder / 'key').read_text()}),
           'rsa': n.new('identities', {'name': 'with an RSA key', 'username': 'tester', 'type': 'ssh', 'sshKey': (folder / 'rsa').read_text(), 'passphrase': (folder / 'phrase').read_text().strip()})}
    entries, results = {}, []
    for c in json.loads(pathlib.Path(cases).read_text()):
        identity = who[c.get('login', 'password')]
        config = {'protocol': 'ssh', 'ip': c['host'], 'port': 22}
        if 'over' in c: config['jumpHosts'] = [entries[c['over']]]
        entries[c['name']] = entry = n.new('entries', {'name': c['name'], 'type': 'server', 'config': config, 'identities': [identity]})
        d, trusted = n.command(entry), '-'
        for _ in range(120):   # the engine starts after the web server
            if 'No engine connected' not in str(d): break
            time.sleep(1); d = n.command(entry)
        for _ in range(2):   # over a jump host two host keys may be unknown
            if not d.get('untrustedPeer'): break
            trusted = n.trust(entry, identity, d['untrustedPeer']['fingerprint'])
            d = n.command(entry)
        answers = [n.command(entry) for _ in range(3)]
        r = {'case': c['name'], 'text': c['text'], 'ok': sum(map(good, answers)), 'of': 3, 'trust': trusted, 'said': next((a.get('errorMessage') or a.get('error') or str(a)[:200] for a in answers if not good(a)), None)}
        if c.get('terminal') and r['ok'] == 3: r['terminal'] = n.terminal(entry, identity)
        if c.get('file') and r['ok'] == 3:
            raw = n.file(entry, identity, c['file'])
            r['file'] = f'{len(raw)} bytes, all right' if raw == NUMBERS else f'not right: {str(raw)[:200]}'
        if c.get('repeat') and repeat and r['ok'] == 3:
            began = time.time()
            with concurrent.futures.ThreadPoolExecutor(6) as pool: many = list(pool.map(lambda _: good(n.command(entry)), range(repeat)))
            r['many'] = f'{sum(many)} of {len(many)}'; r['seconds'] = round(time.time() - began)
        print(json.dumps(r), flush=True); results.append(r)
    pathlib.Path(out).write_text(json.dumps({'name': name, 'results': results}, indent=1))
    (folder / (pathlib.Path(out).name + '.state')).write_text(json.dumps({'token': n.token, 'entries': entries}))   # stays on this machine


def again(base, name, cases, folder, out, first):
    state, n, results = json.loads((pathlib.Path(folder) / (pathlib.Path(first).name + '.state')).read_text()), Nexterm(base), []
    n.token = state['token']
    before = {r['case']: r['ok'] for r in json.loads(pathlib.Path(first).read_text())['results']}
    for c in json.loads(pathlib.Path(cases).read_text()):
        for _ in range(120):
            d = n.command(state['entries'][c['name']])
            if 'No engine connected' not in str(d) and 'refused' not in str(d) and 'reset' not in str(d): break
            time.sleep(1)
        peer = d.get('untrustedPeer')
        r = {'case': c['name'], 'text': c['text'], 'ok': int(good(d)), 'of': 1, 'said': f"asks about the host key again ({peer.get('algorithm')})" if peer else d.get('errorMessage') or d.get('error')}
        if not before[c['name']]: r['cell'] = 'was never reached before, so it is not trusted yet'
        print(json.dumps(r), flush=True); results.append(r)
    pathlib.Path(out).write_text(json.dumps({'name': name, 'results': results}, indent=1))


def table(files):
    runs = [json.loads(pathlib.Path(f).read_text()) for f in files]
    print('| Server allows only | ' + ' | '.join(r['name'] for r in runs) + ' |\n|---' * 1 + '|---' * len(runs) + '|')
    for i, row in enumerate(runs[0]['results']):
        cells = []
        for r in runs:
            x = r['results'][i]
            cell = x.get('cell') or ('works' if x['ok'] == x['of'] else f"{x['ok']} of {x['of']}, {x['said']}")
            for more, words in (('many', ''), ('terminal', 'terminal: '), ('file', 'file over SFTP: ')):
                if more in x: cell += f', {words}{x[more]}'
            cells.append(cell.replace('|', '/'))
        print(f"| {row['text']} | " + ' | '.join(cells) + ' |')


if __name__ == '__main__':
    if sys.argv[1] == 'table': table(sys.argv[2:])
    elif sys.argv[1] == 'again': again(*sys.argv[2:8])
    elif sys.argv[1] == 'engine': engine(*sys.argv[2:4])
    else: run(*sys.argv[2:7], repeat=int(sys.argv[7]) if len(sys.argv) > 7 else 0, login=sys.argv[8] if len(sys.argv) > 8 else None)
