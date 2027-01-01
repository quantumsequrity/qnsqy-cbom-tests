"""A very small registry with one tiny model on port 5000 (HTTPS), and on port 5443 a box that drops every first TLS message above 1460 bytes and passes the rest to port 5000. Port 5444 does the same above 1400 bytes."""
import hashlib, http.server, json, socket, ssl, threading
blob = b'GGUF' + bytes(2000); conf = json.dumps({'model_format': 'gguf', 'rootfs': {'type': 'layers', 'diff_ids': []}}).encode(); dig = lambda b: 'sha256:' + hashlib.sha256(b).hexdigest()
man = json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.docker.distribution.manifest.v2+json', 'config': {'mediaType': 'application/vnd.docker.container.image.v1+json', 'digest': dig(conf), 'size': len(conf)},
                  'layers': [{'mediaType': 'application/vnd.ollama.image.model', 'digest': dig(blob), 'size': len(blob)}]}).encode()
blobs = {dig(blob): blob, dig(conf): conf}
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def do_GET(self):
        last = self.path.split('/')[-1].split('?')[0]; b = man if '/manifests/' in self.path else blobs.get(last); print('registry:', self.command, self.path.replace(last, last[:20]) if last.startswith('sha256') else self.path, self.headers.get('Range', ''), flush=True)
        if self.command == 'GET' and b is not None and b is not man and 'direct' not in self.path:  # as the real registry does: the data lies at another host name
            self.send_response(307); self.send_header('Location', 'https://data.test:' + self.headers['Host'].split(':')[1] + self.path + '?direct=1'); self.send_header('Content-Length', '0'); self.end_headers(); return
        if b is None: self.send_response(404); self.send_header('Content-Length', '0'); self.end_headers(); return
        r = self.headers.get('Range'); code = 200; part = b
        if r: a, z = r.split('=')[1].split('-'); part = b[int(a):int(z) + 1 if z else None]; code = 206
        self.send_response(code); self.send_header('Content-Length', str(len(part))); self.send_header('Accept-Ranges', 'bytes')
        if r: self.send_header('Content-Range', f'bytes {a}-{int(a) + len(part) - 1}/{len(b)}')
        self.end_headers()
        if self.command == 'GET': self.wfile.write(part)
    do_HEAD = do_GET
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain('c.pem', 'k.pem')
class S(http.server.ThreadingHTTPServer):
    def finish_request(self, q, a): H(c.wrap_socket(q, server_side=True), a, self)
threading.Thread(target=S(('0.0.0.0', 5000), H).serve_forever, daemon=True).start()
def need(q, n):
    b = b''
    while len(b) < n:
        x = q.recv(n - len(b))
        if not x: raise EOFError
        b += x
    return b
def pipe(a, b):
    try:
        while x := a.recv(65536): b.sendall(x)
    except OSError: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def box(q, most):
    try:
        h = need(q, 5); first = h + need(q, int.from_bytes(h[3:5], 'big')); drop = len(first) > most; print(f'box: {len(first)} bytes {"DROP" if drop else "pass"}', flush=True)
        if drop:
            while q.recv(65536): pass
            return q.close()
        u = socket.create_connection(('127.0.0.1', 5000)); u.sendall(first); threading.Thread(target=pipe, args=(u, q), daemon=True).start(); pipe(q, u)
    except (OSError, EOFError): q.close()
def listen(port, most):
    l = socket.create_server(('0.0.0.0', port))
    while True: threading.Thread(target=box, args=(l.accept()[0], most), daemon=True).start()
threading.Thread(target=listen, args=(5444, 1400), daemon=True).start(); listen(5443, 1460)
