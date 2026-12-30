// Drives the installed app through the debugging port of its WebView, with the calls that its file browser and
// its terminal make. usage: node drive.mjs BUILD API [NUMBER OF CONNECTIONS IN A ROW]
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const [build, api, many = '0'] = process.argv.slice(2);
const APP = 'com.foxdebug.acode';
const here = import.meta.dirname;
const out = path.resolve('out');
const password = fs.readFileSync(path.join(here, 't/password'), 'utf8').trim();
const cache = `file:///data/user/0/${APP}/cache`;
const cases = [
  { server: 'defaults', port: 2302, text: 'OpenSSH 10.6, its defaults', logins: ['password', 'key'] },
  { server: 'only-hybrid', port: 2301, text: 'OpenSSH 10.6, only mlkem768x25519-sha256', logins: ['password', 'key'] },
  { server: 'new-keys', port: 2303, text: 'OpenSSH 10.6, only mlkem768x25519-sha256, new keys after each MB', logins: ['password'] },
  { server: 'old', port: 2304, text: 'OpenSSH 8.3, its defaults', logins: ['password'] }
];

const clean = (error) => error.message.replace(/^(Uncaught \(in promise\) )?(Error: )?/, '').slice(0, 400);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const adb = (...args) => spawnSync('adb', args, { encoding: 'utf8', maxBuffer: 1 << 26, timeout: 60_000 }).stdout ?? '';
const picture = (name) => {
  const png = spawnSync('adb', ['exec-out', 'screencap', '-p'], { maxBuffer: 1 << 26, timeout: 60_000 }).stdout;
  if (png?.length) fs.writeFileSync(path.join(out, `${api}-${build}-${name}.png`), png);
};
const write = (row) => {
  fs.appendFileSync(path.join(out, 'results.jsonl'), JSON.stringify(row) + '\n');
  console.log(JSON.stringify(row));
};

async function findPage() {
  for (let i = 0; i < 90; i++, await sleep(2000)) {
    const pid = adb('shell', 'pidof', APP).trim().split(/\s+/)[0];
    if (!pid) continue;
    adb('forward', 'tcp:9222', `localabstract:webview_devtools_remote_${pid}`);
    const list = await fetch('http://127.0.0.1:9222/json/list').then((r) => r.json()).catch(() => []);
    const page = list.find((entry) => entry.type === 'page' && entry.webSocketDebuggerUrl);
    if (page) return page;
  }
  throw new Error('the WebView of the app was not found');
}

async function open(url) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = () => reject(new Error('debugging port')); });
  const waiting = new Map();
  let last = 0;
  socket.onmessage = ({ data }) => {
    const message = JSON.parse(data);
    waiting.get(message.id)?.(message);
    waiting.delete(message.id);
  };
  return async (expression, wait = 180_000) => {
    const id = ++last;
    const answer = new Promise((resolve) => waiting.set(id, resolve));
    socket.send(JSON.stringify({ id, method: 'Runtime.evaluate', params: { expression, awaitPromise: true, returnByValue: true } }));
    let timer;
    const late = new Promise((resolve, reject) => { timer = setTimeout(() => reject(new Error(`no answer after ${wait / 1000} s`)), wait); });
    const message = await Promise.race([answer, late]).finally(() => clearTimeout(timer));
    if (message.error) throw new Error(message.error.message);
    const { result, exceptionDetails } = message.result;
    if (exceptionDetails) throw new Error((exceptionDetails.exception?.description ?? exceptionDetails.text).split('\n')[0]);
    return result?.value;
  };
}

// The page may load itself again at the first start, so this is tried a few times.
async function start() {
  for (let i = 1; ; i++) {
    try {
      const page = await findPage();
      const evaluate = await open(page.webSocketDebuggerUrl);
      await evaluate(`new Promise((resolve) => { const timer = setInterval(() => { if (window.sftp && window.nativeReady) { clearInterval(timer); resolve(Promise.race([window.nativeReady, new Promise((late) => setTimeout(late, 20000))]).then(() => true)); } }, 300); })`, 60_000);
      await sleep(8000);
      await evaluate('document.activeElement && document.activeElement.blur()');
      console.log(build, `API ${api}`, page.url, await evaluate('navigator.userAgent'));
      return evaluate;
    } catch (error) {
      console.log(`start, try ${i}: ${error.message}`);
      if (i === 5) { picture('no-start'); throw error; }
      await sleep(3000);
    }
  }
}

// What a person does with the question about a host key: press "Trust and connect" or "Replace key and connect".
async function trusting(pending, row) {
  let done = false;
  const settled = pending.finally(() => { done = true; });
  settled.catch(() => {});
  for (let i = 0; i < 40 && !done; i++, await sleep(1000)) {
    const screen = adb('shell', 'rm -f /data/local/tmp/ui.xml; uiautomator dump /data/local/tmp/ui.xml > /dev/null 2>&1; cat /data/local/tmp/ui.xml 2>/dev/null');
    const button = screen.match(/resource-id="android:id\/(?:button1|aerr_wait)"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/);
    if (!button) {
      if (i === 25) picture('no-question');
      continue;
    }
    if (button[0].includes('button1')) {
      row.question = `${screen.match(/(Unknown SSH host|SSH host key changed)/)?.[1] ?? 'a question'}, ${screen.match(/Key type: ([^&\s"]+)/)?.[1] ?? ''}`.replace(/, $/, '');
      if (!fs.existsSync(path.join(out, `${api}-${build}-question.png`))) picture('question');
    }
    const [x1, y1, x2, y2] = button.slice(1).map(Number);
    adb('shell', 'input', 'tap', String((x1 + x2) >> 1), String((y1 + y2) >> 1));
  }
  return settled;
}

adb('logcat', '-c');
adb('shell', 'am', 'start', '-n', `${APP}/com.foxdebug.acode.MainActivity`);
const evaluate = await start();
picture('start');

const call = (name, ...args) => evaluate(`new Promise((resolve, reject) => sftp.${name}(${args.map((a) => JSON.stringify(a) + ', ').join('')}resolve, (error) => reject(new Error(typeof error === 'string' ? error : JSON.stringify(error)))))`);
const shell = (profile) => evaluate(`new Promise((resolve, reject) => {
  let text = '', session;
  setTimeout(() => reject(new Error('no answer in the terminal: ' + JSON.stringify(text.slice(-200)))), 60000);
  sftp.openShellUsingProfile(${JSON.stringify(profile)}, 80, 24, (event) => {
    if (event.type === 'ready') { session = event.sessionId; sftp.writeShell(session, 'echo $((6*7))-done\\n', () => {}, reject); }
    if (event.type === 'data') { text += atob(event.data); if (text.includes('42-done')) sftp.closeShell(session, () => resolve('works'), reject); }
    if (event.type === 'error') reject(new Error(event.message));
  }, (error) => reject(new Error(typeof error === 'string' ? error : JSON.stringify(error))));
})`);
// The call of the dialog for a new connection.
const save = async (port, how) => (await call('editProfile', null, '10.0.2.2', port, 'tester', how, how === 'password' ? password : '', how === 'key' ? `${cache}/key` : '', '')).profileId;

function readLog(server, since) {
  const { stdout, stderr } = spawnSync('docker', ['logs', '--since', since, server], { encoding: 'utf8', maxBuffer: 1 << 28 });
  const log = `${stdout}${stderr}`;
  const kex = {};
  for (const [, name] of log.matchAll(/kex: algorithm: (\S+)/g)) kex[name] = (kex[name] ?? 0) + 1;
  const hostKeys = [...new Set([...log.matchAll(/kex: host key algorithm: (\S+)/g)].map((m) => m[1]))];
  const offer = log.match(/peer client KEXINIT proposal[^]*?KEX algorithms: (\S+)[^]*?host key algorithms: (\S+)[^]*?ciphers ctos: (\S+)[^]*?MACs ctos: (\S+)/);
  return { kex, hostKeys, offer: offer?.slice(1), warning: log.match(/WARNING: .*post-quantum.*/)?.[0] ?? null };
}

// One step of a case. A step that fails is written down, and the next one runs all the same.
async function step(row, name, work) {
  try {
    row[name] = await work();
  } catch (error) {
    (row.errors ??= []).push(`${name}: ${clean(error)}`);
  }
}
const run = async (text) => {
  const said = await call('exec', `echo ${text}`);
  return said.code === 0 && said.result.trim() === text ? 'works' : JSON.stringify(said);
};

// The key of the user comes into the cache of the app over SFTP. This is also the first connection after the start.
const ready = { api, build, part: 'preparation' };
for (let i = 1; i <= 3 && !ready.tries; i++) {
  try {
    await trusting(call('connectUsingProfile', await save(2302, 'password')), ready);
    await call('getFile', '/home/tester/key', `${cache}/key`);
    ready.tries = i;
  } catch (error) {
    (ready.errors ??= []).push(clean(error));
  }
  await call('close').catch(() => {});
}
write(ready);

for (const { server, port, text, logins } of cases) {
  for (const how of logins) {
    const row = { api, build, part: 'case', server: text, login: how };
    const since = new Date().toISOString();
    let profile;
    try {
      profile = await save(port, how);
      const started = Date.now();
      await trusting(call('connectUsingProfile', profile), row);
      row.connected = true;
      row.seconds = (Date.now() - started) / 1000;
    } catch (error) {
      row.errors = [`${profile ? 'connect' : 'save the login'}: ${clean(error)}`];
    }
    if (row.connected) {
      await step(row, 'file', async () => {
        const name = `${build}-${how}.txt`;
        await call('getFile', '/home/tester/numbers.txt', `${cache}/${name}`);
        await call('putFile', `/home/tester/${name}`, `${cache}/${name}`);
        const { status, stdout } = spawnSync('docker', ['exec', server, 'sh', '-c', `cmp /home/tester/numbers.txt /home/tester/${name} && wc -c < /home/tester/${name}`], { encoding: 'utf8' });
        return status === 0 ? `${stdout.trim()} bytes down and up, the same` : 'not the same';
      });
      await step(row, 'terminal', () => shell(profile));
      await step(row, 'command', () => run('hello'));
    }
    await call('close').catch(() => {});
    await sleep(500);
    Object.assign(row, readLog(server, since));
    write(row);
  }
}

if (Number(many)) {
  const { server, port, text } = cases[1];
  const profile = await save(port, 'key');

  // What the file browser does: connect, list a folder, close.
  const browse = { api, build, part: 'connections', server: text, planned: Number(many), good: 0 };
  let since = new Date().toISOString();
  let started = Date.now();
  for (let i = 0; i < browse.planned; i++) {
    try {
      await call('connectUsingProfile', profile);
      if ((await call('lsDir', '/home/tester')).some((file) => file.name === 'numbers.txt')) browse.good++;
    } catch (error) {
      (browse.errors ??= []).push(clean(error));
    }
    await call('close').catch(() => {});
  }
  browse.seconds = (Date.now() - started) / 1000;
  browse.kex = readLog(server, since).kex;
  write(browse);

  // What only plugins use: one command after the other over the same connection.
  const commands = { api, build, part: 'commands', server: text, planned: Number(many), good: 0, withoutCode: 0, failed: 0 };
  let connected = false;
  since = new Date().toISOString();
  started = Date.now();
  for (let i = 0; i < commands.planned; i++) {
    try {
      if (!connected) await call('connectUsingProfile', profile);
      connected = true;
      const said = await run(String(i));
      if (said === 'works') commands.good++;
      else {
        commands.withoutCode++;
        (commands.errors ??= []).push(said);
      }
    } catch (error) {
      commands.failed++;
      (commands.errors ??= []).push(clean(error));
      connected = false;
      await call('close').catch(() => {});
    }
  }
  commands.seconds = (Date.now() - started) / 1000;
  const { stdout, stderr } = spawnSync('docker', ['logs', '--since', since, server], { encoding: 'utf8', maxBuffer: 1 << 28 });
  commands.disconnects = [...new Set([...`${stdout}${stderr}`.matchAll(/(?:Received disconnect|Disconnected) from [^:]*:?\s*(.*)/g)].map((m) => m[1].replace(/\d+/g, 'N').trim()).filter(Boolean))].slice(0, 6);
  write(commands);
}
picture('end');
process.exit(0);
