import { createPrivateKey } from 'crypto';
import fs from 'fs';
import http from 'http';
import https from 'https';
import net, { type AddressInfo } from 'net';
import path from 'path';

// ML-DSA keys for these trials only: a seed of 32 zero bytes, as PKCS#8. The certificates in certs/ belong to them.
const testKey = (algorithm: string) =>
  createPrivateKey({
    key: Buffer.concat([Buffer.from(`3034020100300b06096086480165030403${algorithm}04228020`, 'hex'), Buffer.alloc(32)]),
    format: 'der',
    type: 'pkcs8'
  }).export({ format: 'pem', type: 'pkcs8' });

// TLS 1.3 with AES 256 GCM, hybrid key exchange and ML-DSA signatures, and nothing else.
const strict = {
  minVersion: 'TLSv1.3',
  ciphers: 'TLS_AES_256_GCM_SHA384',
  ecdhCurve: 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024',
  sigalgs: 'mldsa87:mldsa65:mldsa44'
} as const;

export const startServers = async () => {
  const read = (folder: string | undefined, file: string) => fs.readFileSync(path.join(folder!, file));
  const list: [string, https.ServerOptions][] = [
    ['ML-DSA-44', { key: testKey('11'), cert: read(process.env.CERTS, 'mldsa44.crt'), ...strict }],
    ['ML-DSA-65', { key: testKey('12'), cert: read(process.env.CERTS, 'mldsa65.crt'), ...strict }],
    ['ML-DSA-87', { key: testKey('13'), cert: read(process.env.CERTS, 'mldsa87.crt'), ...strict }],
    ['ECDSA, no limits', { key: read(process.env.CONTROL, 'localhost.key'), cert: read(process.env.CONTROL, 'localhost.crt') }]
  ];
  const running: { name: string; port: number; server: https.Server; count: { served: number; refused: number } }[] = [];
  for (const [name, options] of list) {
    const count = { served: 0, refused: 0 };
    const server = https.createServer(options, (req, res) => {
      count.served++;
      res.end('hello');
    });
    server.on('tlsClientError', () => count.refused++);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    running.push({ name, port: (server.address() as AddressInfo).port, server, count });
  }
  return running;
};

export const stopServers = (running: { server: https.Server }[]) =>
  Promise.all(running.map(({ server }) => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  }));

// An HTTP proxy that counts its tunnels.
export const startProxy = async () => {
  const proxy = { port: 0, tunnels: 0, stop: () => server.close() };
  const server = http.createServer().on('connect', (req, client, head) => {
    proxy.tunnels++;
    const [host, port] = String(req.url).split(':');
    const target = net.connect(Number(port), host, () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      target.write(head);
      client.pipe(target).pipe(client);
    });
    target.on('error', () => client.destroy());
    client.on('error', () => target.destroy());
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  proxy.port = (server.address() as AddressInfo).port;
  return proxy;
};

// Sends the open request and gives back what the response pane says about it. The app may still show another request:
// so the address in the URL bar has to be the right one, otherwise the request is opened once more.
export const send = async (page: any, pane: any, port: number, openAgain: () => Promise<void>): Promise<string> => {
  const urlBar = page.locator('#request-url .CodeMirror:visible').first();
  for (let attempt = 0; attempt < 5; attempt++) {
    const url = await urlBar.innerText({ timeout: 10_000 }).catch(() => '');
    if (url.includes(String(port))) {
      await page.getByTestId('send-arrow-icon').click();
      for (let i = 0; i < 40; i++) {
        await page.waitForTimeout(500);
        const text = (await pane.innerText()).replace(/\s*\n\s*/g, ' ');
        if (/\b[1-5]\d\d [A-Z]|error/i.test(text)) return text;
      }
    }
    await openAgain().catch(() => {});
    await page.waitForTimeout(1000);
  }
  return 'NOT MEASURED';
};

export const note = (row: Record<string, unknown>) =>
  fs.appendFileSync(process.env.RESULTS!, JSON.stringify({ system: `${process.platform} ${process.arch}`, ...row }) + '\n');
