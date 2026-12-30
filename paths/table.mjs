// Every way to the server, before and after the change, as one table. Then the unit tests on the TLS library of the app:
// the job stops when a test fails with the change that did not fail without it.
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
if (now.some((name) => !old.includes(name))) process.exit(1);
