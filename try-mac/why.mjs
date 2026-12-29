// why.mjs [folder of the page]: what Safari can read of a file that its driver chooses
import { createServer } from 'node:http'; import { spawn } from 'node:child_process'; import { readFile, writeFile, mkdir, stat } from 'node:fs/promises'; import { join, extname, normalize, resolve } from 'node:path';
const site = process.argv[2]; const later = (t) => new Promise((g) => setTimeout(g, t));
const kinds = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const first = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval' 'unsafe-inline'; worker-src blob:; connect-src 'self'; style-src 'self' 'unsafe-inline'">`;
const plain = (policy) => `<!doctype html><html><head><meta charset="utf-8">${policy}</head><body><input id="files" type="file" multiple><script>window.kept = []; document.getElementById('files').onchange = (event) => { window.kept = [...event.target.files]; if (window.clear) event.target.value = ''; };</script></body></html>`;
const server = createServer(async (ask, answer) => { let path = normalize(decodeURIComponent(new URL(ask.url, 'http://x').pathname));
  if (path === '/plain') return answer.writeHead(200, { 'content-type': 'text/html' }).end(plain('')); if (path === '/first') return answer.writeHead(200, { 'content-type': 'text/html' }).end(plain(first));
  if (path === '/') path = '/index.html'; try { const content = await readFile(join(site, path)); answer.writeHead(200, { 'content-type': kinds[extname(path)] ?? 'application/octet-stream' }).end(content); } catch { answer.writeHead(404).end(); } });
await new Promise((g) => server.listen(8080, '127.0.0.1', g)); const address = 'http://127.0.0.1:8080';
const driver = spawn('safaridriver', ['-p', '4444'], { stdio: 'inherit' }); await later(3000);
const api = async (method, path, body) => { const r = await fetch(`http://localhost:4444${path}`, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) }); const { value } = await r.json(); if (value?.error) throw new Error(`${value.error}: ${String(value.message).slice(0, 300)}`); return value; };
const { sessionId } = await api('POST', '/session', { capabilities: { alwaysMatch: { browserName: 'safari' } } }); const s = `/session/${sessionId}`;
const run = (script, ...args) => api('POST', `${s}/execute/sync`, { script, args }); const wait = (script, ...args) => api('POST', `${s}/execute/async`, { script, args });
const pick = async (names) => { const element = Object.values(await api('POST', `${s}/element`, { using: 'css selector', value: '#files' }))[0]; await api('POST', `${s}/element/${element}/value`, { text: names.join('\n') }); await later(500); };
const TRY = `const done = arguments[arguments.length - 1]; (async () => {
  const out = []; const [f, g] = window.kept; out.push('files ' + window.kept.length + ', size ' + f?.size + ', name ' + f?.name); if (!f) return out;
  const parts = { slice: f.slice(0, 16), middle: f.slice(5, 21), row: new Blob([f, g ?? f]).slice(0, 16), ...(f.size < 1e6 ? { whole: f } : {}) };
  const code = 'self.onmessage = ({ data }) => { const out = {}; const reader = new FileReaderSync(); for (const [name, b] of Object.entries(data)) { try { out[name] = reader.readAsArrayBuffer(b).byteLength; } catch (e) { out[name] = e.name + ": " + e.message; } } self.postMessage(out); };';
  for (const [name, b] of Object.entries(parts)) {
    try { out.push('page, arrayBuffer, ' + name + ': ' + (await b.arrayBuffer()).byteLength); } catch (e) { out.push('page, arrayBuffer, ' + name + ': ' + e.name + ' ' + e.message); }
    out.push('page, FileReader, ' + name + ': ' + await new Promise((r) => { const x = new FileReader(); x.onload = () => r(x.result.byteLength); x.onerror = () => r(x.error.name + ' ' + x.error.message); x.readAsArrayBuffer(b); }));
  }
  const worker = new Worker(URL.createObjectURL(new Blob([code]))); const said = await new Promise((r) => { worker.onmessage = ({ data }) => r(data); worker.onerror = () => r('no worker'); worker.postMessage(parts); setTimeout(() => r('no answer'), 20000); });
  out.push('worker, FileReaderSync: ' + JSON.stringify(said)); return out; })().then(done, (e) => done(['ended ' + e]));`;
const LOCK = `const lock = document.createElement('meta'); lock.httpEquiv = 'Content-Security-Policy'; lock.content = "default-src 'none'; script-src 'wasm-unsafe-eval' 'unsafe-eval' 'unsafe-inline'; worker-src blob:; style-src 'unsafe-inline'"; document.head.append(lock);`;
try {
  await api('POST', `${s}/timeouts`, { script: 60000, pageLoad: 60000 });
  await mkdir('small', { recursive: true }); const small = []; for (let at = 0; at < 3; at += 1) { const name = resolve('small', `${at}.conf`); await writeFile(name, 'ssl_protocols TLSv1;\n'.repeat(at + 1)); small.push(name); }
  const large = resolve('large.bin'); await writeFile(large, Buffer.alloc(50 << 20, 'ssl_protocols TLSv1;\n')); console.log('large', (await stat(large)).size);
  for (const [path, clear, lock] of [['/plain', false, false], ['/plain', true, false], ['/first', true, false], ['/first', true, true]]) for (const files of [small.slice(0, 1), small, [large]]) {
    await api('POST', `${s}/url`, { url: address + path }); await run('window.clear = arguments[0]', clear); if (lock) await run(LOCK);
    try { await pick(files); console.log(`== ${path}${clear ? ', field emptied' : ''}${lock ? ', locked' : ''}, ${files.length} file(s)`); for (const l of await wait(TRY)) console.log('  ', l); } catch (e) { console.log('  ', e.message); }
  }
  if (site) for (const files of [small.slice(0, 1), small, [large]]) {
    await api('POST', `${s}/url`, { url: address }); await later(8000); await pick(files); await later(3000);
    console.log('== the page:', await run('return document.getElementById("what").textContent')); console.log('  ', String(await run(`return document.getElementById('report').shadowRoot.textContent`)).replace(/\s+/g, ' ').replace(/^.*?How it was made/, '').slice(0, 1500));
    console.log('   says of what it could not read:', (String(await run(`return document.getElementById('report').shadowRoot.textContent`)).match(/[^.]{0,120}(Error|could not|not readable)[^.]{0,160}/g) ?? []).slice(0, 4));
  }
} catch (e) { console.log('ended:', e.message); process.exitCode = 1; } finally { await api('DELETE', s).catch(() => {}); driver.kill(); server.close(); server.closeAllConnections(); }
