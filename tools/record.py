"""A TCP relay that writes down what stands in clear text at the start of a TLS connection.

listen port -> server port. It changes nothing on the way. Kept for each connection:
  first and second ClientHello: size, versions, groups (key exchanges) in their order, key shares with their size, ALPN
  the answer: HelloRetryRequest, version, chosen group, alert
"""
import socket
import threading

GROUPS = {
    0x0017: 'P-256', 0x0018: 'P-384', 0x0019: 'P-521', 0x001d: 'X25519', 0x001e: 'X448',
    0x0200: 'MLKEM512', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024',
    0x11eb: 'SecP256r1MLKEM768', 0x11ec: 'X25519MLKEM768', 0x11ed: 'SecP384r1MLKEM1024',
    0x6399: 'X25519Kyber768Draft00',
}
VERSIONS = {0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3'}
ALERTS = {0: 'close_notify', 40: 'handshake_failure', 42: 'bad_certificate', 46: 'certificate_unknown', 47: 'illegal_parameter',
          48: 'unknown_ca', 50: 'decode_error', 70: 'protocol_version', 80: 'internal_error', 109: 'missing_extension', 116: 'certificate_required'}
RETRY = bytes.fromhex('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')  # RFC 8446, 4.1.3


def grease(value):
    return value & 0x0f0f == 0x0a0a and value >> 8 == value & 0xff


def name(value):
    return GROUPS.get(value, f'0x{value:04x}')


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def take(self, count):
        if self.at + count > len(self.data):
            raise ValueError('cut off')
        self.at += count
        return self.data[self.at - count:self.at]

    def number(self, size):
        return int.from_bytes(self.take(size), 'big')

    def part(self, size):
        return Reader(self.take(self.number(size)))

    def more(self):
        return self.at < len(self.data)


def extensions(reader):
    found = {}
    if reader.more():
        block = reader.part(2)
        while block.more():
            kind = block.number(2)
            found[kind] = block.part(2)
    return found


def client_hello(body):
    r = Reader(body)
    version = r.number(2)
    r.take(32)
    r.part(1)
    r.part(2)
    r.part(1)
    ext = extensions(r)
    hello = {'bytes': len(body) + 4, 'versions': [VERSIONS.get(version, hex(version))], 'groups': [], 'shares': [], 'alpn': []}
    if 43 in ext:
        block = ext[43].part(1)
        values = []
        while block.more():
            values.append(block.number(2))
        hello['versions'] = [VERSIONS.get(v, hex(v)) for v in values if not grease(v)]
    if 10 in ext:
        block = ext[10].part(2)
        while block.more():
            value = block.number(2)
            if not grease(value):
                hello['groups'].append(name(value))
    if 51 in ext:
        block = ext[51].part(2)
        while block.more():
            value, share = block.number(2), block.part(2)
            if not grease(value):
                hello['shares'].append([name(value), len(share.data)])
    if 16 in ext:
        block = ext[16].part(2)
        while block.more():
            hello['alpn'].append(block.part(1).data.decode('latin1'))
    return hello


def server_hello(body):
    r = Reader(body)
    version = r.number(2)
    retry = r.take(32) == RETRY
    r.part(1)
    r.take(3)
    ext = extensions(r)
    answer = {'version': VERSIONS.get(ext[43].number(2) if 43 in ext else version, '?')}
    group = name(ext[51].number(2)) if 51 in ext else None
    return ({'retry': group} if retry else {**answer, 'group': group})


def messages(data):
    """The handshake messages and alerts that are not encrypted: (type, body), an alert as ('alert', level, code)."""
    r, pending, retry = Reader(data), b'', False
    try:
        while r.more():
            kind = r.number(1)
            r.take(2)
            payload = r.part(2).data
            if kind == 21 and len(payload) == 2:
                yield 'alert', payload[0], payload[1]
            elif kind == 20 and not retry:
                return  # what follows is encrypted (TLS 1.2)
            elif kind == 23:
                return
            elif kind == 22:
                pending += payload
                while len(pending) >= 4 and len(pending) >= 4 + int.from_bytes(pending[1:4], 'big'):
                    size = int.from_bytes(pending[1:4], 'big')
                    body, message = pending[4:4 + size], pending[0]
                    pending = pending[4 + size:]
                    if message in (1, 2):
                        retry = message == 1 or body[2:34] == RETRY
                    yield message, body, None
    except ValueError:
        return


def describe(sent, received):
    out = {'client_hello': [], 'answer': {}}
    for kind, body, code in messages(sent):
        if kind == 1:
            out['client_hello'].append(client_hello(body))
        elif kind == 'alert':
            out['client_alert'] = ALERTS.get(code, str(code))
    for kind, body, code in messages(received):
        if kind == 2:
            out['answer'].update(server_hello(body))
        elif kind == 12 and body[0] == 3:  # ServerKeyExchange of TLS 1.2, named curve
            out['answer']['group'] = name(int.from_bytes(body[1:3], 'big'))
        elif kind == 'alert':
            out['answer']['alert'] = ALERTS.get(code, str(code))
    return out


class Recorder:
    """relay(8443, 18443, 'any') starts one port. .label is written to every connection that begins from now on."""

    def __init__(self):
        self.label, self.seen, self.lock, self.open = None, [], threading.Lock(), 0

    def relay(self, listen, to, server, address='127.0.0.1'):
        sock = socket.create_server((address, listen), backlog=64)
        threading.Thread(target=self.accept, args=(sock, to, server), daemon=True).start()

    def accept(self, sock, to, server):
        while True:
            client, _ = sock.accept()
            threading.Thread(target=self.serve, args=(client, to, server, self.label), daemon=True).start()

    def serve(self, client, to, server, label):
        with self.lock:
            self.open += 1
        kept, port = [b'', b''], None
        try:
            upstream = socket.create_connection(('127.0.0.1', to), 10)
            port = upstream.getsockname()[1]  # the server writes it into its log too
            upstream.settimeout(60)
            client.settimeout(60)

            def pump(source, target, index):
                try:
                    while data := source.recv(65536):
                        if len(kept[index]) < 262144:
                            kept[index] += data
                        target.sendall(data)
                except OSError:
                    pass
                for s in (source, target):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

            back = threading.Thread(target=pump, args=(upstream, client, 1), daemon=True)
            back.start()
            pump(client, upstream, 0)
            back.join(5)
            upstream.close()
        except OSError as error:
            kept[1] = kept[1] or b''
            print('relay:', error, flush=True)
        finally:
            client.close()
            with self.lock:
                self.open -= 1
                self.seen.append({'label': label, 'server': server, 'port': port, **describe(*kept)})

    def of(self, label):
        with self.lock:
            return [c for c in self.seen if c['label'] == label]
