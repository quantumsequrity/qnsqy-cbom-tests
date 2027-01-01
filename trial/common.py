"""Shared parts: a server that is started with settings, a relay that reads the TLS hellos on the wire, a question with OpenSSL, the rows."""
import json, os, pathlib, re, shutil, signal, socket, subprocess, sys, threading, time, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(os.environ.get('WORK', 'work')).resolve()
PKI = WORK / 'pki'
NAMES = {0x11ec: 'X25519MLKEM768', 0x11eb: 'SecP256r1MLKEM768', 0x11ed: 'SecP384r1MLKEM1024', 0x1d: 'x25519', 0x17: 'secp256r1', 0x18: 'secp384r1', 0x19: 'secp521r1', 0x1e: 'x448'}


# ---- the TLS hellos, read from the bytes on the wire ----
def u16(b, i): return b[i] << 8 | b[i + 1]


def extensions(b, i):
    end, i, found = i + 2 + u16(b, i), i + 2, {}
    while i < end:
        found[u16(b, i)] = b[i + 4:i + 4 + u16(b, i + 2)]
        i += 4 + u16(b, i + 2)
    return found


def messages(data):
    """The handshake messages that are not encrypted, and the first alert."""
    joined, i, alert = b'', 0, None
    while i + 5 <= len(data) and data[i] in (20, 21, 22):
        body = data[i + 5:i + 5 + u16(data, i + 3)]
        if data[i] == 21: alert = body[1] if len(body) > 1 else None; break
        if data[i] == 22: joined += body
        i += 5 + u16(data, i + 3)
    out, i = [], 0
    while i + 4 <= len(joined):
        n = int.from_bytes(joined[i + 1:i + 4], 'big')
        if i + 4 + n > len(joined): break
        out.append((joined[i], joined[i:i + 4 + n])); i += 4 + n
    return out, alert


def client_hello(b):
    i = 4 + 2 + 32; i += 1 + b[i]; i += 2 + u16(b, i); i += 1 + b[i]
    x = extensions(b, i) if i + 2 <= len(b) else {}
    name = lambda v: NAMES.get(v, '%04x' % v)
    grease = lambda v: v & 0x0f0f == 0x0a0a and v >> 8 == v & 255
    groups = [u16(x[10], j) for j in range(2, len(x[10]), 2)] if 10 in x else []
    shares, j = [], 2
    while 51 in x and j < len(x[51]): shares.append(u16(x[51], j)); j += 4 + u16(x[51], j + 2)
    return {'offers': [name(g) for g in groups if not grease(g)], 'shares': [name(g) for g in shares if not grease(g)]}


def server_says(data):
    """'X25519MLKEM768', 'TLS 1.2 x25519', 'refused (alert 40)'; 'asked again, ' in front when the server sent a HelloRetryRequest."""
    seen, alert = messages(data)
    again, tls12 = '', False
    for kind, b in seen:
        if kind == 2:
            i = 4 + 2 + 32; i += 1 + b[i]; i += 3
            x = extensions(b, i) if i + 2 <= len(b) else {}
            if 43 not in x: tls12 = True; continue
            group = NAMES.get(u16(x[51], 0), '%04x' % u16(x[51], 0)) if 51 in x else 'no group'
            if b[6:10] == bytes.fromhex('cf21ad74'): again = 'asked again, '; continue
            return again + group
        if kind == 12 and tls12: return 'TLS 1.2 ' + NAMES.get(u16(b, 5), '%04x' % u16(b, 5))
    if alert is not None: return again + 'refused (alert %d)' % alert
    return 'TLS 1.2 without a group' if tls12 else again + 'closed'


class Relay:
    """Listens on a free port, passes everything on to the target, keeps the first bytes of both directions."""
    def __init__(self, target):
        self.target, self.seen = target, []
        self.s = socket.create_server(('127.0.0.1', 0)); self.port = self.s.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try: a, _ = self.s.accept()
            except OSError: return
            try: b = socket.create_connection(('127.0.0.1', self.target), 5)
            except OSError: a.close(); continue
            entry = [b'', b'']; self.seen.append(entry)
            for src, dst, k in ((a, b, 0), (b, a, 1)): threading.Thread(target=self.pump, args=(src, dst, entry, k), daemon=True).start()

    @staticmethod
    def pump(src, dst, entry, k):
        try:
            while d := src.recv(65536):
                if len(entry[k]) < 65536: entry[k] += d
                dst.sendall(d)
        except OSError: pass
        for s in (dst, src):
            try: s.shutdown(socket.SHUT_RDWR if s is src else socket.SHUT_WR)
            except OSError: pass

    def first(self):
        """What the first connection said: the offer of the client and the answer of the server."""
        for c, s in list(self.seen):
            hello = [b for kind, b in messages(c)[0] if kind == 1]
            if hello: return client_hello(hello[0]) | {'server': server_says(s)}
        return {'offers': [], 'shares': [], 'server': 'no hello'}

    def close(self): self.s.close()


# ---- OpenSSL as a client, in a container with a fixed version ----
def openssl(port, *options):
    """Offers what the options say. A star in front of a group means that its key share is sent at once."""
    r = subprocess.run(['docker', 'exec', '-i', 'openssl', 'timeout', '10', 'openssl', 's_client', '-connect', '127.0.0.1:%d' % port, '-CAfile', '/pki/ca.crt', *options],
                       input='Q\n', capture_output=True, text=True).stdout
    if 'New, (NONE)' in r or not re.search(r'^New, TLSv', r, re.M): return 'refused'
    group = re.search(r'^Negotiated TLS1\.3 group: (\S+)', r, re.M) or re.search(r'^(?:Peer|Server) Temp Key: (?:ECDH, )?([^,\n]+)', r, re.M)
    group = {'X25519': 'x25519', 'prime256v1': 'secp256r1', 'P-256': 'secp256r1'}.get(group[1], group[1]) if group else 'without a group'
    return ('TLS 1.2 ' if 'New, TLSv1.2' in r else '') + group


# ---- a server of the distribution ----
def write_conf(source, target, settings):
    lines, left = [], dict(settings)
    for line in open(source):
        key = line.split('=')[0].strip()
        lines.append('%s=%s\n' % (key, left.pop(key)) if key in left and not line.startswith('#') else line)
    target.write_text(''.join(lines) + ''.join('%s=%s\n' % kv for kv in left.items()))


class Server:
    """A broker (bin/pulsar standalone) or a proxy (bin/pulsar proxy) with the given settings."""
    count = 0

    def __init__(self, home, kind, settings, ports):
        Server.count += 1; self.ports = (6650, 6651, 8080, 8443) if kind == 'standalone' else ports
        self.dir = WORK / ('%s-%d' % (kind, Server.count)); self.dir.mkdir(parents=True)
        name = {'standalone': 'standalone.conf', 'proxy': 'proxy.conf'}[kind]
        write_conf(home / 'conf' / name, self.dir / name, settings)
        env = os.environ | {'PULSAR_MEM': '-Xms256m -Xmx768m -XX:MaxDirectMemorySize=768m', 'PULSAR_LOG_DIR': str(self.dir), 'PULSAR_LOG_APPENDER': 'Console',
                            'PULSAR_STANDALONE_CONF': str(self.dir / name), 'PULSAR_PROXY_CONF': str(self.dir / name)}
        extra = ['--metadata-dir', str(self.dir / 'meta'), '--bookkeeper-dir', str(self.dir / 'bk'), '-nfw', '-nss', '-a', 'localhost'] if kind == 'standalone' else []
        self.log = self.dir / 'log.txt'; self.began = time.time()
        self.p = subprocess.Popen([str(home / 'bin/pulsar'), kind, *extra], stdout=open(self.log, 'w'), stderr=subprocess.STDOUT, env=env, cwd=self.dir, start_new_session=True)
        self.state = self.wait(kind, ports)
        self.started = self.state == 'starts'

    def wait(self, kind, ports):
        """Ready means: the ports are open, and a broker says so itself and has made its first namespace."""
        while time.time() - self.began < 120:
            code = self.p.poll()
            if code is not None: return 'stops with code %d' % code
            if all(open_port(p) for p in ports) and (kind == 'proxy' or 'essaging service is ready' in self.text() and namespace_there()): return 'starts'
            time.sleep(0.5)
        return 'not ready after 120 seconds'

    def text(self): return self.log.read_text(errors='replace')

    def says(self, *words):
        """The lines of the log with one of the words, each once, without the time and the thread."""
        return list(dict.fromkeys(re.sub(r'^\S+ \[[^]]*\] (\w+) +\S+ - ', r'\1 ', l)[:400] for l in self.text().splitlines() if any(w in l for w in words)))

    def stop(self):
        try: os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError: pass
        self.p.wait()
        for d in ('meta', 'bk'): shutil.rmtree(self.dir / d, ignore_errors=True)
        end = time.time() + 20
        while time.time() < end and any(open_port(p) for p in self.ports): time.sleep(0.2)


def namespace_there():
    try: return b'public/default' in urllib.request.urlopen('http://127.0.0.1:8080/admin/v2/namespaces/public', timeout=2).read()
    except OSError: return False


def open_port(p):
    with socket.socket() as s:
        s.settimeout(1); return s.connect_ex(('127.0.0.1', p)) == 0


# ---- the rows ----
class Rows:
    """Every measured case is a row. The run is red when a planned row is missing or when a result is not the one in expected.json."""
    def __init__(self, job): self.job, self.rows = job, {}

    def add(self, key, result, **more):
        if key in self.rows: sys.exit('the same case twice: ' + key)
        self.rows[key] = {'result': result} | more
        print('%-120s %s  %s' % (key, result, ' '.join('%s=%s' % kv for kv in more.items())), flush=True)

    def end(self):
        WORK.mkdir(exist_ok=True); (WORK / ('rows-%s.json' % self.job)).write_text(json.dumps(self.rows, indent=1))
        f = HERE / 'expected.json'
        want = json.loads(f.read_text()).get(self.job, {}) if f.exists() else {}
        wrong = [(k, want.get(k, 'nothing planned'), v['result']) for k, v in self.rows.items() if want and want.get(k) != v['result']] + [(k, w, 'not measured') for k, w in want.items() if k not in self.rows]
        for k, w, v in wrong: print('NOT AS PLANNED: %s: planned %s, measured %s' % (k, w, v))
        print('%s: planned %s, measured %d, not as planned %d' % (self.job, len(want) or 'nothing yet', len(self.rows), len(wrong)))
        sys.exit(1 if wrong else 0)
