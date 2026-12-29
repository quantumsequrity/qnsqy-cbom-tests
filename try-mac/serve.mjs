// serve.mjs <folder>: the page on this computer
import { createServer } from 'node:http'; import { readFile } from 'node:fs/promises'; import { join, extname, normalize } from 'node:path';
const kinds = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
createServer(async (ask, answer) => { let path = normalize(decodeURIComponent(new URL(ask.url, 'http://x').pathname)); if (path === '/') path = '/index.html';
  try { const content = await readFile(join(process.argv[2], path)); answer.writeHead(200, { 'content-type': kinds[extname(path)] ?? 'application/octet-stream' }).end(content); } catch { answer.writeHead(404).end(); } }).listen(8080, '127.0.0.1');
