// Every way to the server, before and after the change, as one table, and a count: a planned way that was not measured
// stops the job. Then the unit tests on the TLS library of the app: the job stops when a test fails with the change that
// did not fail without it.
import fs from 'node:fs';

const out = (text) => {
  console.log(text);
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text + '\n');
};
const rows = fs.readFileSync(process.env.PATHS, 'utf8').trim().split('\n').map((line) => JSON.parse(line));
const cell = (row) => {
  const answers = Object.values(row.results);
  const same = answers.every((answer) => answer === answers[0]);
  return `${same ? answers[0] : answers.join(', ')}${row.tunnels === null ? '' : ` (${row.tunnels} tunnels)`}`;
};
const before = rows.filter((row) => row.state === 'before');
out(`### Every way to a server with ML-DSA-44, 65 and 87, ${rows[0].tls}, ${rows[0].system}\n`);
out('| Way | Certificate check | Without the change | With the change |\n|---|---|---|---|');
for (const old of before) {
  const now = rows.find((row) => row.state === 'after' && row.http === old.http && row.way === old.way && row.check === old.check);
  out(`| HTTP/${old.http}, ${old.way} | ${old.check} | ${cell(old)} | ${now ? cell(now) : 'not measured'} |`);
}

const problems = [];
for (const state of ['before', 'after'])
  for (const http of ['1.1', '2'])
    for (const way of ['direct', 'HTTP proxy', 'HTTPS proxy', 'SOCKS5 proxy', 'PAC file, HTTP proxy'])
      for (const check of ['on', 'off']) {
        const found = rows.filter((row) => row.state === state && row.http === http && row.way === way && row.check === check);
        const answers = found.flatMap((row) => Object.values(row.results));
        const good = answers.filter((answer) => answer === (http === '2' ? 'TLSv1.3 h2' : '200 hello')).length;
        const through = way === 'direct' || found[0]?.tunnels >= 3;
        if (found.length !== 1 || answers.length !== 3 || good !== (state === 'after' ? 3 : 0) || !through)
          problems.push(`${state}, HTTP/${http}, ${way}, check ${check}: ${found.map(cell).join(' / ') || 'no row'}`);
      }
if (rows.length !== 40) problems.push(`${rows.length} rows, planned were 40`);
out(problems.length ? `\n### Not as planned\n\n${problems.map((line) => `- ${line}`).join('\n')}\n` : '\nAll 40 planned rows were measured, 3 servers each: none connects without the change, all connect with it.\n');
if (problems.length) process.exitCode = 1;

const failed = (state) => {
  const report = JSON.parse(fs.readFileSync(`${process.env.UNIT}/${state}.json`, 'utf8'));
  const names = report.testResults.flatMap((file) =>
    file.assertionResults.length === 0 && file.status === 'failed'
      ? [`${file.name.split(/[\\/]/).pop()} (did not start)`]
      : file.assertionResults.filter((test) => test.status === 'failed').map((test) => `${file.name.split(/[\\/]/).pop()}: ${test.fullName}`));
  out(`- ${state === 'before' ? 'Without' : 'With'} the change: ${report.numPassedTests} passed, ${report.numFailedTests} failed, ${report.numPassedTestSuites} of ${report.numTotalTestSuites} files`);
  return names;
};
out(`\n### Unit tests of packages/bruno-requests on ${rows[0].tls}\n`);
const [old, now] = [failed('before'), failed('after')];
for (const name of now) out(`  - fails ${old.includes(name) ? 'without the change too' : 'only with the change'}: ${name}`);
if (now.some((name) => !old.includes(name))) process.exitCode = 1;
