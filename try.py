#!/usr/bin/env python3
"""Drives one Nexterm over its web API, with the Python standard library only.

try.py run BASE NAME CASES.json SECRETS OUT.json [REPEAT]   one account, one entry for each SSH server, each host key accepted
                                                            once, then a command three times (REPEAT times where the case says so)
try.py table OUT.json ...                                   the results side by side, as Markdown

SECRETS is a folder with the files `password` and `key`, made for this run only. Nothing of them is printed."""
import concurrent.futures, json, pathlib, secrets, sys, time, urllib.error, urllib.parse, urllib.request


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

    def start(self):
        for _ in range(120):
            if self.call('GET', '/api/service/version', wait=5)[0] == 200: break
            time.sleep(1)
        else: sys.exit('the web server does not answer')
        name, password = 'tester', secrets.token_hex(12)
        print('register', self.call('POST', '/api/accounts/register', {'username': name, 'password': password, 'firstName': 'Test', 'lastName': 'Run'})[0])
        code, d = self.call('POST', '/api/auth/login', {'username': name, 'password': password})
        self.token = d.get('token') if isinstance(d, dict) else None
        if not self.token: sys.exit(f'no login: {code} {d}')
        return self.call('GET', '/api/service/version')[1]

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

    def file(self, entry, identity, path):
        code, d = self.call('POST', '/api/connections', {'entryId': entry, 'identityId': identity, 'type': 'sftp'})
        if 'sessionId' not in d: return f'no session: {code} {str(d)[:200]}'
        query = urllib.parse.urlencode({'sessionToken': self.token, 'sessionId': d['sessionId'], 'path': path})
        for _ in range(20):
            code, raw = self.call('GET', '/api/entries/sftp/?' + query)
            if code == 200: break
            time.sleep(1)
        self.call('DELETE', '/api/connections/' + d['sessionId'])
        return raw if code == 200 else f'{code} {str(raw)[:200]}'


def good(d): return bool(d.get('success')) and d.get('stdout', '').strip() == 'hello'


def run(base, name, cases, folder, out, repeat=0):
    folder, n = pathlib.Path(folder), Nexterm(base)
    print('version', n.start())
    who = {'password': n.new('identities', {'name': 'with a password', 'username': 'tester', 'type': 'password', 'password': (folder / 'password').read_text().strip()}),
           'key': n.new('identities', {'name': 'with a key', 'username': 'tester', 'type': 'ssh', 'sshKey': (folder / 'key').read_text()})}
    entries, results = {}, []
    for c in json.loads(pathlib.Path(cases).read_text()):
        identity = who[c.get('login', 'password')]
        config = {'protocol': 'ssh', 'ip': c['host'], 'port': 22}
        if 'over' in c: config['jumpHosts'] = [entries[c['over']]]
        entries[c['name']] = entry = n.new('entries', {'name': c['name'], 'type': 'server', 'config': config, 'identities': [identity]})
        d, trusted = n.command(entry), '-'
        for _ in range(2):   # over a jump host two host keys may be unknown
            if not d.get('untrustedPeer'): break
            trusted = n.trust(entry, identity, d['untrustedPeer']['fingerprint'])
            d = n.command(entry)
        answers = [n.command(entry) for _ in range(3)]
        r = {'case': c['name'], 'text': c['text'], 'ok': sum(map(good, answers)), 'of': 3, 'trust': trusted, 'said': next((a.get('errorMessage') or a.get('error') or str(a)[:200] for a in answers if not good(a)), None)}
        if c.get('file') and r['ok'] == 3:
            raw = n.file(entry, identity, c['file'])
            r['file'] = 'read' if raw == c['file_says'].encode() else f'not read: {str(raw)[:200]}'
        if c.get('repeat') and repeat and r['ok'] == 3:
            began = time.time()
            with concurrent.futures.ThreadPoolExecutor(6) as pool: many = list(pool.map(lambda _: good(n.command(entry)), range(repeat)))
            r['many'] = f'{sum(many)} of {len(many)}'; r['seconds'] = round(time.time() - began)
        print(json.dumps(r), flush=True); results.append(r)
    pathlib.Path(out).write_text(json.dumps({'name': name, 'results': results}, indent=1))


def table(files):
    runs = [json.loads(pathlib.Path(f).read_text()) for f in files]
    print('| Server allows only | ' + ' | '.join(r['name'] for r in runs) + ' |\n|---' * 1 + '|---' * len(runs) + '|')
    for i, row in enumerate(runs[0]['results']):
        cells = []
        for r in runs:
            x = r['results'][i]
            cell = 'works' if x['ok'] == x['of'] else f"{x['ok']} of {x['of']}, {x['said']}"
            for more in ('many', 'file'):
                if more in x: cell += f", {'file over SFTP: ' if more == 'file' else ''}{x[more]}"
            cells.append(cell.replace('|', '/'))
        print(f"| {row['text']} | " + ' | '.join(cells) + ' |')


if __name__ == '__main__':
    if sys.argv[1] == 'table': table(sys.argv[2:])
    else: run(*sys.argv[2:7], repeat=int(sys.argv[7]) if len(sys.argv) > 7 else 0)
