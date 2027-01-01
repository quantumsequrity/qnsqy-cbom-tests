"""Puts the rows of all jobs together: the counts, and the table that a reader wants first. usage: summary.py FOLDER PLANNED-JOBS"""
import json, os, pathlib, sys
from cases import H, X

jobs = {d['job']: d for d in (json.loads(f.read_text()) for f in sorted(pathlib.Path(sys.argv[1]).glob('**/rows-*.json')))}
rows = {j: d['rows'] for j, d in jobs.items()}
planned, measured = sum(d['planned'] for d in jobs.values()), sum(len(r) for r in rows.values())
wrong = sum(v['result'] != v['want'] for r in rows.values() for v in r.values())
out = ['## Result', '', 'Jobs planned %s, there %d. Connections and starts planned %d, measured %d, not as the rule says %d.' % (sys.argv[2], len(jobs), planned, measured, wrong), '',
       '### Broker and producer of the branch: who decides on the group', '', '| JDK | Broker, `ssl.provider` | Broker, `ssl.named.groups` | Producer, `ssl.named.groups` | Result |', '|---|---|---|---|---|']
short = lambda r: r.split(': ')[1]
for job in ('branch-25', 'branch-27'):
    for provider in ('JDK', 'Conscrypt'):
        for broker in (H + ',' + X, X + ',' + H):
            for client in (H + ',' + X, X + ',' + H):
                out.append('| %s | %s | `%s` | `%s` | %s |' % (job[7:], {'JDK': 'not set'}.get(provider, provider), broker, client, short(rows[job]['%s: [%s] <- own producer, JDK, [%s]' % (provider, broker, client)]['result'])))
out += ['', '### Each list on JDK 25, asked by OpenSSL 3.5', '']
r = rows['branch-25']; offers = list(dict.fromkeys(k.split(' <- OpenSSL, ')[1] for k in r if ' <- OpenSSL, ' in k))
out += ['| Provider and list of the listener | ' + ' | '.join(offers) + ' |', '|---' * (len(offers) + 1) + '|']
out += ['| %s | %s |' % (t, ' | '.join(r['%s <- OpenSSL, %s' % (t, o)]['result'] for o in offers)) for t in dict.fromkeys(k.split(' <- ')[0] for k in r if ' <- OpenSSL, ' in k)]
out += ['', '### Starts on JDK 17', ''] + ['- %s: %s. %s' % (k, v['result'], ' '.join(v['log'][:1])) for k, v in rows['branch-17'].items()]
print('\n'.join(out))
if p := os.environ.get('GITHUB_STEP_SUMMARY'): open(p, 'a').write('\n'.join(out) + '\n')
sys.exit(0 if len(jobs) == int(sys.argv[2]) and planned == measured and not wrong else 1)
