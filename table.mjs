// Writes the lines of the trial as one table. Then it counts: every planned case has to be there and has to be complete,
// or the job stops and names what was not measured.
import fs from 'node:fs';

const rows = fs.existsSync('out/results.jsonl') ? fs.readFileSync('out/results.jsonl', 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [];
const count = (kex) => Object.entries(kex ?? {}).map(([name, n]) => `${name} (${n})`).join(', ') || '-';
const cell = (text) => String(text).replace(/\|/g, '/').replace(/\s+/g, ' ');
const errors = (row) => (row.errors ?? []).join('; ');
const part = (name) => rows.filter((row) => row.part === name);
const text = [
  '| Android API | Build | Server | Login | Question about the host key | Connection | File over SFTP | Terminal | Command (only plugins use it) | Key exchange, from the log of the server | Host key | Warning in the log of the server | Error |',
  '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
  ...part('case').map((r) => `| ${[
    r.api, r.build, r.server, r.login, r.question ?? 'none', r.connected ? `yes, ${r.seconds} s` : 'no', r.file ?? '-', r.terminal ?? '-', r.command ?? '-',
    count(r.kex), r.hostKeys?.join(', ') || '-', r.warning ? 'yes' : 'no', errors(r)
  ].map(cell).join(' | ')} |`),
  '',
  ...part('preparation').map((r) => `First connection, ${r.build}: question about the host key: ${r.question ?? 'none'}. ${r.tries ? `Worked at try ${r.tries}` : 'Did not work'}${r.errors ? `, before that: ${cell(errors(r))}` : ''}\n`),
  ...part('connections').map((r) => `${r.build}, ${r.server}: ${r.good} of ${r.planned} times connect, list a folder, close, ${r.seconds} s, ${count(r.kex)}${r.errors ? `, errors: ${cell(errors(r))}` : ''}\n`),
  ...part('commands').map((r) => `${r.build}, ${r.server}: ${r.good} of ${r.planned} commands in a row right, ${r.withoutCode} without an exit code, ${r.failed} failed, ${r.seconds} s${r.errors ? `. ${cell(errors(r)).slice(0, 600)}` : ''}. The server says at the end of a connection: ${cell(r.disconnects.join(' / ')) || 'nothing'}\n`),
  ...part('case').filter((r) => r.offer && r.login === 'password' && r.server.includes('10.6, its')).map((r) => `Offered by the app, ${r.build}:\n\n- key exchange: ${r.offer[0]}\n- host key: ${r.offer[1]}\n- cipher: ${r.offer[2]}\n- MAC: ${r.offer[3]}\n`),
  ...new Set(rows.filter((r) => r.warning).map((r) => `Warning, ${r.build}: \`${r.warning.trim()}\`\n`))
].join('\n');
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);

const hybridOnly = 'OpenSSH 10.6, only mlkem768x25519-sha256';
const plan = [
  ['OpenSSH 10.6, its defaults', 'password'], ['OpenSSH 10.6, its defaults', 'key'],
  [hybridOnly, 'password'], [hybridOnly, 'key'], [`${hybridOnly}, new keys after each MB`, 'password'],
  ['OpenSSH 8.3, its defaults', 'password']
].flatMap(([server, login]) => [{ build: 'before', server, login }, { build: 'after', server, login }]);
const problems = [];
for (const { build, server, login } of plan) {
  const found = part('case').filter((r) => r.build === build && r.server === server && r.login === login);
  const say = (what) => problems.push(`${build}, ${server}, ${login}: ${what}`);
  if (found.length !== 1) { say(`${found.length} rows`); continue; }
  const [row] = found;
  // The app as it is has no hybrid key exchange: there, and only there, the connection itself has to fail.
  const refused = !row.connected && row.errors?.[0]?.startsWith('connect: ');
  // A command may fail, that is a result. It only has to be tried.
  const complete = row.connected && /the same$/.test(row.file) && row.terminal === 'works' && (row.command || row.errors?.some((line) => line.startsWith('command: ')));
  if (build === 'before' && server.startsWith(hybridOnly) ? !refused : !complete) say(errors(row) || 'not complete, or connected against the plan');
}
for (const build of ['before', 'after']) {
  if (part('preparation').filter((r) => r.build === build && r.tries).length !== 1) problems.push(`${build}: no first connection`);
}
const [connections] = part('connections');
if (!connections || connections.good !== connections.planned) problems.push(`connections in a row: ${connections ? `${connections.good} of ${connections.planned}` : 'none'}`);
const [commands] = part('commands');
if (!commands || commands.good + commands.withoutCode + commands.failed !== commands.planned) problems.push('commands in a row: not all tried');
const planned = plan.length + 4;
if (rows.length !== planned) problems.push(`${rows.length} rows, planned were ${planned}`);
const verdict = problems.length ? `### Not as planned\n\n${problems.map((line) => `- ${cell(line)}`).join('\n')}\n` : `All ${planned} planned rows were measured.\n`;
console.log(verdict);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, verdict);
if (problems.length) process.exit(1);
