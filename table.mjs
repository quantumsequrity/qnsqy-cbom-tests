// Writes the lines of the trial as one table, and stops the job when a build has no lines.
import fs from 'node:fs';

const rows = fs.existsSync('out/results.jsonl') ? fs.readFileSync('out/results.jsonl', 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [];
const count = (kex) => Object.entries(kex ?? {}).map(([name, n]) => `${name} (${n})`).join(', ') || '-';
const cell = (text) => String(text).replace(/\|/g, '/').replace(/\s+/g, ' ');
const text = [
  '| Android API | Build | Server | Login | Question about the host key | Connection | Command | File over SFTP | Terminal | Key exchange, from the log of the server | Host key | Warning in the log of the server | Error |',
  '|---|---|---|---|---|---|---|---|---|---|---|---|---|',
  ...rows.filter((r) => !r.rounds).map((r) => `| ${[
    r.api, r.build, r.server, r.login, r.question ?? 'none', r.connected ? `yes, ${r.seconds} s` : 'no', r.command ?? '-', r.file ?? '-', r.terminal ?? '-',
    count(r.kex), r.hostKeys?.join(', ') || '-', r.warning ? 'yes' : 'no', r.error ?? ''
  ].map(cell).join(' | ')} |`),
  '',
  ...rows.filter((r) => r.rounds).map((r) => `${r.build}, ${r.server}: ${r.good} of ${r.rounds} connections in a row, ${r.seconds} s, ${count(r.kex)}${r.error ? `, last error: ${cell(r.error)}` : ''}\n`),
  ...rows.filter((r) => r.offer && r.login === 'password' && r.server.includes('10.6, its')).map((r) => `Offered by the app, ${r.build}:\n\n- key exchange: ${r.offer[0]}\n- host key: ${r.offer[1]}\n- cipher: ${r.offer[2]}\n- MAC: ${r.offer[3]}\n`),
  ...new Set(rows.filter((r) => r.warning).map((r) => `Warning, ${r.build}: \`${r.warning.trim()}\`\n`))
].join('\n');
console.log(text);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${text}\n`);
if (new Set(rows.map((r) => r.build)).size < 2) process.exit(1);
