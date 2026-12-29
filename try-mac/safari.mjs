// safari.mjs <folder of the page> <large file>: the page in Safari, through safaridriver
import { createServer } from 'node:http'; import { spawn, spawnSync } from 'node:child_process'; import { readFile, writeFile, mkdir, access } from 'node:fs/promises'; import { join, extname, normalize, resolve } from 'node:path'; import { randomBytes } from 'node:crypto'; import { homedir } from 'node:os';
const [, , site, large] = process.argv; const later = (t) => new Promise((g) => setTimeout(g, t));
const kinds = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const server = createServer(async (ask, answer) => { let path = normalize(decodeURIComponent(new URL(ask.url, 'http://x').pathname)); if (path === '/') path = '/index.html';
  try { const content = await readFile(join(site, path)); answer.writeHead(200, { 'content-type': kinds[extname(path)] ?? 'application/octet-stream' }).end(content); } catch { console.log('missing', path); answer.writeHead(404).end(); } });
await new Promise((g) => server.listen(8080, '127.0.0.1', g)); const address = 'http://127.0.0.1:8080/';
const driver = spawn('safaridriver', ['-p', '4444'], { stdio: 'inherit' }); await later(3000);
const api = async (method, path, body) => { const r = await fetch(`http://localhost:4444${path}`, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) }); const { value } = await r.json(); if (value?.error) throw new Error(`${value.error}: ${String(value.message).slice(0, 300)}`); return value; };
let sessionId; for (let at = 1; !sessionId; at += 1) try { ({ sessionId } = await api('POST', '/session', { capabilities: { alwaysMatch: { browserName: 'safari' } } })); } catch (e) { console.log('session', at, e.message); if (at === 4) process.exit(1); spawnSync('killall', ['Safari']); await later(8000); }
const s = `/session/${sessionId}`;
const run = (script, ...args) => api('POST', `${s}/execute/sync`, { script, args }); const wait = (script, ...args) => api('POST', `${s}/execute/async`, { script, args });
await mkdir('out', { recursive: true }); const shot = async (name) => writeFile(`out/${name}.png`, Buffer.from(await api('GET', `${s}/screenshot`), 'base64'));
const says = async (name, wanted, time = 60) => { const from = Date.now(); let now = ''; while (Date.now() - from < time * 1000 && !wanted.test(now)) { await later(100); now = String(await run('return document.getElementById("what")?.textContent ?? ""')).replaceAll('\u00a0', ' '); } console.log(wanted.test(now) ? 'good' : 'WRONG', name, ((Date.now() - from) / 1000).toFixed(1), 's:', now); if (!wanted.test(now)) process.exitCode = 1; };
const choose = (make) => run(`const list = new DataTransfer(); for (const file of (${make})()) list.items.add(file); const field = document.getElementById('files'); field.files = list.files; field.dispatchEvent(new Event('change'));`);
try {
  await api('POST', `${s}/timeouts`, { script: 60000, pageLoad: 60000 });
  await api('POST', `${s}/url`, { url: address }); console.log(await run('return navigator.userAgent'));
  const ready = /^\|true\|Drop a file here\|\d/; let start = ''; for (const from = Date.now(); Date.now() - from < 60000 && !ready.test(start);) { await later(500); start = await run('return [document.getElementById("what").textContent, document.getElementById("result").hidden, document.getElementById("drop").innerText, document.getElementById("version").textContent].join("|")'); }
  console.log(ready.test(start) ? 'good' : 'WRONG', 'a fresh page asks for a file:', start); if (!ready.test(start)) process.exitCode = 1; await shot('start');
  await run('document.querySelector("[data-example=image]").click()'); await says('the example is scanned', /^Example: shop-image\.tar, 9 files read\.\n3 of them have/); await shot('example');
  for (const to of ['https://example.com/', address]) console.log('fetch', to, await wait('const done = arguments[arguments.length - 1]; fetch(arguments[0], { mode: "no-cors" }).then(() => done("SENT"), () => done("refused"))', to));
  await choose(`() => Array.from({ length: 3000 }, (_, at) => new File(['ssl_protocols TLSv1.2;'], at + '.conf'))`); await says('3,000 files', /^3,000 files read\.\nAll of them have/); await shot('many');
  try { // 1,200 small files from the disk, each with another key, some at the limit of 64 KiB
    const names = []; await mkdir('keys', { recursive: true });
    for (let at = 0; at < 1200; at += 1) { const key = Buffer.concat([Buffer.from('0000000b7373682d6564323535313900000020', 'hex'), randomBytes(32)]).toString('base64'); const name = resolve('keys', `${at}.pub`); await writeFile(name, `${'# a line\n'.repeat(at % 9 ? at % 50 : 7200 + at / 9)}ssh-ed25519 ${key} a\n`); names.push(name); }
    const element = Object.values(await api('POST', `${s}/element`, { using: 'css selector', value: '#files' }))[0]; await api('POST', `${s}/element/${element}/value`, { text: names.join('\n') });
    await says('1,200 files from the disk', /^1,200 files( read\.\nAll of them have .*|, 1,200 could not be read\.\n)$/, 120);
  } catch (e) { console.log('no files from the disk through the driver:', e.message); }
  try { const element = Object.values(await api('POST', `${s}/element`, { using: 'css selector', value: '#files' }))[0]; await api('POST', `${s}/element/${element}/value`, { text: large }); await says('a large file from the disk', /big\.tar, ([\d,]+ files? read\.|1 file\. It could not be read\.)/, 300); await shot('large'); } catch (e) { console.log('no file from the disk through the driver:', e.message); }
  try { await run('document.querySelector("[data-save=cyclonedx]").click()'); await later(4000); console.log('saved:', await access(join(homedir(), 'Downloads', 'cbom.json')).then(() => 'yes', () => 'not seen in Downloads')); } catch (e) { console.log('save:', e.message); }
  server.close(); server.closeAllConnections();
  await choose(`() => [new File(['Ciphers 3des-cbc'], 'sshd_config')]`); await says('without the network', /^sshd_config, 1 file read\.\nIt has cryptography that has to change\.$/); await shot('offline');
} catch (e) { console.log('ended:', e.message); process.exitCode = 1; } finally { await api('DELETE', s).catch(() => {}); driver.kill(); server.close(); server.closeAllConnections(); }
