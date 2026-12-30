// Every way from Bruno's request code to a server with an ML-DSA certificate: direct, through an HTTP, an HTTPS and a
// SOCKS5 proxy, through a PAC file, and over HTTP/2, each with the certificate check on and off.
// This process (Node with OpenSSL 3.5) has the servers and the proxies. The requests come from paths.spec.ts, which runs
// Bruno's own source in Electron as Node, so with the TLS library of the desktop app.
// Usage, in packages/bruno-requests: node paths.mjs before|after
import { spawn } from 'node:child_process';
import { createPrivateKey } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';

const state = process.argv[2];
const read = (folder, file) => fs.readFileSync(path.join(process.env[folder], file));
const testKey = (algorithm) =>
  createPrivateKey({
    key: Buffer.concat([Buffer.from(`3034020100300b06096086480165030403${algorithm}04228020`, 'hex'), Buffer.alloc(32)]),
    format: 'der',
    type: 'pkcs8'
  }).export({ format: 'pem', type: 'pkcs8' });
const mlDsa = {
  'ML-DSA-44': { key: testKey('11'), cert: read('CERTS', 'mldsa44.crt') },
  'ML-DSA-65': { key: testKey('12'), cert: read('CERTS', 'mldsa65.crt') },
  'ML-DSA-87': { key: testKey('13'), cert: read('CERTS', 'mldsa87.crt') }
};
const strict = {
  minVersion: 'TLSv1.3',
  ciphers: 'TLS_AES_256_GCM_SHA384',
  ecdhCurve: 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024',
  sigalgs: 'mldsa87:mldsa65:mldsa44'
};
const ecdsa = { key: read('CONTROL', 'localhost.key'), cert: read('CONTROL', 'localhost.crt') };

const listen = async (server) => {
  server.on('error', () => {});
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
};

const tunnels = { http: 0, https: 0, socks: 0 };
const join = (a, b) => {
  a.pipe(b).pipe(a);
  a.on('error', () => b.destroy());
  b.on('error', () => a.destroy());
};
const onConnect = (kind) => (req, client, head) => {
  tunnels[kind]++;
  const [host, port] = req.url.split(':');
  const target = net.connect(Number(port), host, () => {
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    target.write(head);
    join(client, target);
  });
  target.on('error', () => client.destroy());
};
// SOCKS5 without a password, for IPv4 addresses only: greeting, then "connect to a.b.c.d:port".
const socks = net.createServer((client) => {
  client.on('error', () => {});
  client.once('data', () => {
    client.write(Buffer.from([5, 0]));
    client.once('data', (request) => {
      if (request[0] !== 5 || request[1] !== 1 || request[3] !== 1) return client.destroy();
      tunnels.socks++;
      const target = net.connect(request.readUInt16BE(8), [...request.subarray(4, 8)].join('.'), () => {
        client.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
        join(client, target);
      });
      target.on('error', () => client.destroy());
    });
  });
});

const ports = { servers: {}, h2: {} };
for (const [name, identity] of Object.entries(mlDsa)) {
  ports.servers[name] = await listen(https.createServer({ ...identity, ...strict }, (req, res) => res.end('hello')));
  ports.h2[name] = await listen(http2.createSecureServer(identity, (req, res) => res.end('hello')));
}
ports.http = await listen(http.createServer().on('connect', onConnect('http')));
ports.https = await listen(https.createServer(ecdsa).on('connect', onConnect('https')));
ports.socks = await listen(socks);
ports.pac = await listen(http.createServer((req, res) => res.end(`function FindProxyForURL() { return "PROXY 127.0.0.1:${ports.http}"; }`)));
ports.count = await listen(http.createServer((req, res) => res.end(JSON.stringify(tunnels))));

// The flag is for the PAC file: its script engine is loaded with import().
const child = spawn(process.env.CLIENT ?? process.execPath, ['--experimental-vm-modules', process.env.JEST, '--runInBand', 'paths.spec'], {
  env: { ...process.env, ELECTRON_RUN_AS_NODE: '1', STATE: state, PORTS: JSON.stringify(ports) },
  stdio: 'inherit'
});
const [code] = await once(child, 'exit');
process.exit(code ?? 1);
