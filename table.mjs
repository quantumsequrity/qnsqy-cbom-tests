// Writes the lines of the trials as one table, and stops the job when nothing was written.
import fs from 'node:fs';

const rows = fs.existsSync(process.env.RESULTS) ? fs.readFileSync(process.env.RESULTS, 'utf8').trim().split('\n').map((line) => JSON.parse(line)) : [];
const cell = (text) => text.replace(/\|/g, '/').replace(/^\s*Response\s+(Headers\s*\d*\s+)?(Timeline\s+)?(Tests\s+)?/, '').slice(0, 260);
const table = [
  '| System | App | Electron | Way | Certificate check | Server | Response pane |',
  '|---|---|---|---|---|---|---|',
  ...rows.map((r) => `| ${r.system} | ${r.app} | ${r.electron} | ${r.way ?? 'direct'} | ${r.check} | ${r.server} | ${cell(r.pane)} |`)
].join('\n');
console.log(table);
fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, table + '\n');
if (rows.length === 0) process.exit(1);
