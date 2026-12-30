// Writes the lines of the trial as one table. Then it counts: every planned case has to be there and has to be complete,
// or the job stops and names what was not measured.
import fs from 'node:fs';

const rows = fs.existsSync('out/results.jsonl') ? fs.readFileSync('out/results.jsonl', 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [];
const count = (kex) => Object.entries(kex ?? {}).map(([name, n]) => `${name} (${n})`).join(', ') || '-';
const cell = (text) => String(text).replace(/\|/g, '/').replace(/\s+/g, ' ');
const text = [
  '| Android API | Build | Server | Login | Question about the host key | Connection | Command | File over SFTP | Terminal | Key exchange, from the log of the server | Host key | Warning in the log of the server | Error |',
  '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
  ...rows.filter((r) => !r.rounds).map((r) => `| ${[
    r.api, r.build, r.server, r.login, r.question ?? 'none', r.connected ? `yes, ${r.seconds} s` : 'no', r.command ?? '-', r.file ?? '-', r.terminal ?? '-',
    count(r.kex), r.hostKeys?.join(', ') || '-', r.warning ? 'yes' : 'no', r.error ? `${r.step}: ${r.error}` : ''
  ].map(cell).join(' | ')} |`),
  '',
  ...rows.filter((r) => r.rounds).map((r) => `${r.build}, ${r.server}: ${r.good} of ${r.rounds} connections in a row, ${r.seconds} s, ${count(r.kex)}${r.error ? `, last error: ${cell(r.error)}` : ''}\n`),
  ...rows.filter((r) => r.offer && r.login === 'password' && r.server.includes('10.6, its')).map((r) => `Offered by the app, ${r.build}:\n\n- key exchange: ${r.offer[0]}\n- host key: ${r.offer[1]}\n- cipher: ${r.offer[2]}\n- MAC: ${r.offer[3]}\n`),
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
  const found = rows.filter((r) => !r.rounds && r.build === build && r.server === server && r.login === login);
  const say = (what) => problems.push(`${build}, ${server}, ${login}: ${what}`);
  if (found.length !== 1) { say(`${found.length} rows`); continue; }
  const [row] = found;
  const complete = !row.error && row.connected && row.command === 'works' && /the same$/.test(row.file) && row.terminal === 'works';
  // The app as it is has no hybrid key exchange: there, and only there, the connection itself has to fail.
  if (build === 'before' && server.startsWith(hybridOnly) ? row.step !== 'connect' : !complete) say(row.error ? `${row.step}: ${row.error}` : 'not complete, or connected against the plan');
}
const inARow = rows.filter((r) => r.rounds);
if (inARow.length !== 1 || inARow[0].good !== inARow[0].rounds) problems.push(`connections in a row: ${inARow.map((r) => `${r.good} of ${r.rounds}`).join(', ') || 'none'}`);
if (rows.length !== plan.length + 1) problems.push(`${rows.length} rows, planned were ${plan.length + 1}`);
const verdict = problems.length ? `### Not as planned\n\n${problems.map((line) => `- ${cell(line)}`).join('\n')}\n` : `All ${plan.length + 1} planned cases were measured.\n`;
console.log(verdict);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, verdict);
if (problems.length) process.exit(1);
