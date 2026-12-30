// Writes the lines of the trials as one table. Then it counts: every planned request has to be there, with the answer
// and with the server that saw it, or the job stops and names what was not measured.
import fs from 'node:fs';

const rows = fs.existsSync(process.env.RESULTS) ? fs.readFileSync(process.env.RESULTS, 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [];
const cell = (text) => text.replace(/\|/g, '/').replace(/^\s*Response\s+(Headers\s*\d*\s+)?(Timeline\s+)?(Tests\s+)?/, '').slice(0, 260);
const table = [
  '| System | App | Electron | Way | Certificate check | Server | Served | Handshakes refused | Response pane |',
  '|---|---|---|---|---|---|---|---|---|',
  ...rows.map((r) => `| ${r.system} | ${r.app} | ${r.electron} | ${r.way ?? 'direct'} | ${r.check} | ${r.server} | ${r.served} | ${r.refused} | ${cell(r.pane)} |`)
].join('\n');
console.log(table);
fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, table + '\n');

const servers = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ECDSA, no limits'];
const plan = ['direct', 'HTTP proxy'].flatMap((way) => ['on', 'off'].flatMap((check) => servers.map((server) => ({ app: 'main with the change', way, check, server, answer: true }))));
if (process.platform === 'win32') {
  plan.push(...['on', 'off'].flatMap((check) => servers.map((server) => ({ app: 'released 4.4.0', way: 'direct', check, server, answer: server.startsWith('ECDSA') }))));
}
const problems = [];
for (const { app, way, check, server, answer } of plan) {
  const found = rows.filter((r) => r.app === app && (r.way ?? 'direct') === way && r.check === check && r.server === server);
  const good = answer ? (r) => /\b200 OK\b/.test(r.pane) && r.served > 0 : (r) => /HANDSHAKE_FAILURE/.test(r.pane) && r.served === 0 && r.refused > 0;
  if (found.length !== 1 || !good(found[0])) problems.push(`${app}, ${way}, check ${check}, ${server}: ${found.length ? found.map((r) => cell(r.pane)).join(' / ') : 'no row'}`);
}
if (rows.length !== plan.length) problems.push(`${rows.length} rows, planned were ${plan.length}`);
const verdict = problems.length ? `\n### Not as planned\n\n${problems.map((line) => `- ${line}`).join('\n')}\n` : `\nAll ${plan.length} planned requests were measured, with the planned answer.\n`;
console.log(verdict);
fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, verdict);
if (problems.length) process.exitCode = 1;
