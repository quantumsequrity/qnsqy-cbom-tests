// try.mjs: open the page in Chrome as a visitor does, and look whether its
// example was scanned. Needs Node.js 22 and Google Chrome or Chromium.
//
// Usage: node web/try.mjs [folder of the page]
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, extname, normalize } from 'node:path';

const site = process.argv[2] ?? join(import.meta.dirname, 'site');
const kinds = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const missing = [];
const server = createServer(async (ask, answer) => {
  let path = normalize(decodeURIComponent(new URL(ask.url, 'http://x').pathname));
  if (path === '/') path = '/index.html';
  try {
    const content = await readFile(join(site, path));
    answer.writeHead(200, { 'content-type': kinds[extname(path)] ?? 'application/octet-stream' }).end(content);
  } catch {
    missing.push(path);
    answer.writeHead(404).end();
  }
});
await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
const address = `http://127.0.0.1:${server.address().port}/`;

const profile = await mkdtemp(join(tmpdir(), 'page-'));
const chrome = spawn(process.env.CHROME ?? 'google-chrome', ['--headless=new', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${profile}`, address], { stdio: ['ignore', 'ignore', 'pipe'] });
let said = '';
let right = false;
try {
  const port = await new Promise((good, bad) => {
    let heard = '';
    chrome.stderr.on('data', (more) => {
      heard += more;
      const found = heard.match(/ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (found) good(found[1]);
    });
    chrome.on('exit', () => bad(new Error(`Chrome did not start: ${heard}`)));
  });
  let page;
  while (!page) page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((one) => one.url === address);
  const line = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((ready) => { line.onopen = ready; });
  let count = 0;
  const ask = (expression) => new Promise((good) => {
    const id = count += 1;
    const hear = ({ data }) => {
      const news = JSON.parse(data);
      if (news.id !== id) return;
      line.removeEventListener('message', hear);
      good(news.result.result.value);
    };
    line.addEventListener('message', hear);
    line.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, awaitPromise: true } }));
  });
  for (const end = Date.now() + 60000; Date.now() < end && !right;) {
    said = await ask('document.getElementById("what")?.textContent ?? ""');
    right = /^shop-image\.tar: 9 files read, \d+ with cryptography, \d+ findings$/.test(said);
    await new Promise((later) => setTimeout(later, 200));
  }
  // The picture for others: it is made, and it has its size.
  const picture = await ask(`new Promise((good) => {
    HTMLAnchorElement.prototype.click = () => {};
    const make = URL.createObjectURL;
    URL.createObjectURL = (blob) => {
      createImageBitmap(blob).then(({ width, height }) => good(blob.type + ' ' + width + 'x' + height), () => good('no picture'));
      return make.call(URL, blob);
    };
    const button = document.getElementById('picture');
    if (button) button.click(); else good('no button for a picture');
  })`);
  if (picture !== 'image/png 1200x630') { right = false; said += `; ${picture}`; }
  // The policy of the page: nothing can be sent to another place.
  const sent = await ask('fetch("https://example.com/", { mode: "no-cors" }).then(() => "sent", () => "refused")');
  if (sent !== 'refused') { right = false; said += '; a connection to another place was possible'; }
} finally {
  chrome.kill();
  server.close();
  await new Promise((gone) => { chrome.exitCode === null ? chrome.on('exit', gone) : gone(); });
  await rm(profile, { recursive: true, force: true, maxRetries: 5 });
}
console.log(`the page says: ${said}`);
if (missing.length) console.log(`missing: ${missing.join(', ')}`);
process.exit(right && !missing.length ? 0 : 1);
