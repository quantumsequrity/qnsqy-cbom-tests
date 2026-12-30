import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { getHttpHttpsAgents } from './http-https-agents';
import { connectThroughProxy } from './http2/proxy-tunnel';
import { establishTlsConnection } from './http2/tls-connect-options';

const ports = JSON.parse(process.env.PORTS!);
const algorithms = Object.keys(ports.servers);
const manual = (protocol: string, port: number) => ({
  appLevelProxyConfig: { source: 'manual', config: { protocol, hostname: '127.0.0.1', port, auth: { disabled: true } } }
});
// The way, the settings of the proxy, and the proxy that has to count tunnels.
const ways: [string, object, string | null][] = [
  ['direct', {}, null],
  ['HTTP proxy', manual('http', ports.http), 'http'],
  ['HTTPS proxy', manual('https', ports.https), 'https'],
  ['SOCKS5 proxy', manual('socks5', ports.socks), 'socks'],
  ['PAC file, HTTP proxy', { systemProxyConfig: { pac_url: `http://127.0.0.1:${ports.pac}/proxy.pac` } }, 'http']
];

const get = (url: string, agent?: any): Promise<string> =>
  new Promise((resolve, reject) => {
    const request = (url.startsWith('https:') ? https : http).get(url, { agent }, (response) => {
      let body = '';
      response.on('data', (part) => (body += part)).on('end', () => resolve(`${response.statusCode} ${body}`));
    });
    request.on('error', reject).setTimeout(10_000, () => request.destroy(new Error('no answer in 10 s')));
  });
const count = async (kind: string | null): Promise<number> =>
  kind ? JSON.parse((await get(`http://127.0.0.1:${ports.count}/`)).slice(4))[kind] : 0;
const short = (error: any) => String(error?.message ?? error).replace(/^.*?(SSLV3_ALERT_HANDSHAKE_FAILURE|sslv3 alert handshake failure|tlsv1 alert [a-z ]+).*$/is, 'handshake failure').slice(0, 160);

type Row = { http: string; way: string; check: string; results: Record<string, string>; tunnels: number | null };
const note = (row: Row) => {
  fs.appendFileSync(process.env.PATHS!, JSON.stringify({ system: `${process.platform} ${process.arch}`, state: process.env.STATE, tls: process.versions.electron ? `Electron ${process.versions.electron}` : `OpenSSL ${process.versions.openssl}`, ...row }) + '\n');
  if (row.tunnels !== null) expect(row.tunnels).toBeGreaterThanOrEqual(algorithms.length);
  if (process.env.STATE === 'after') {
    expect(Object.values(row.results)).toEqual(algorithms.map(() => (row.http === '2' ? 'TLSv1.3 h2' : '200 hello')));
  }
};

const agentFor = async (requestUrl: string, shouldVerifyTls: boolean, proxy: object) =>
  (await getHttpHttpsAgents({
    requestUrl,
    collectionPath: '/',
    options: { noproxy: false, shouldVerifyTls, shouldUseCustomCaCertificate: true, customCaCertificateFilePath: process.env.CA_FILE!, shouldKeepDefaultCaCertificates: true },
    ...proxy
  })).httpsAgent as any;

describe.each(['on', 'off'])('certificate check %s', (check) => {
  it.each(ways)('HTTP/1.1, %s', async (way, proxy, kind) => {
    const results: Record<string, string> = {};
    const before = await count(kind);
    for (const name of algorithms) {
      const url = `https://127.0.0.1:${ports.servers[name]}/`;
      const agent = await agentFor(url, check === 'on', proxy);
      results[name] = await get(url, agent).catch(short);
    }
    note({ http: '1.1', way, check, results, tunnels: kind && (await count(kind)) - before });
  }, 60_000);

  it.each(ways)('HTTP/2, %s', async (way, proxy, kind) => {
    const results: Record<string, string> = {};
    const before = await count(kind);
    const tlsOptions = check === 'on' ? { ca: fs.readFileSync(process.env.CA_FILE!) } : { rejectUnauthorized: false };
    for (const name of algorithms) {
      const port = ports.h2[name];
      const agent = kind && await agentFor(`https://127.0.0.1:${port}/`, check === 'on', proxy);
      const connect = agent
        ? connectThroughProxy({ agent, hostname: '127.0.0.1', port, tlsOptions, alpnProtocols: ['h2'], timeoutMs: 3000 })
        : establishTlsConnection({ hostname: '127.0.0.1', port, tlsOptions });
      results[name] = await connect.then(({ socket, protocol, alpn }) => {
        socket.destroy();
        return `${protocol} ${alpn}`;
      }, short);
    }
    note({ http: '2', way, check, results, tunnels: kind && (await count(kind)) - before });
  }, 60_000);
});
