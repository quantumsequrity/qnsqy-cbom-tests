"""Puts the rows of all jobs together: the counts, and the tables that a reader wants first. usage: summary.py FOLDER PLANNED-JOBS"""
import json, os, pathlib, sys
from cases import H, X

jobs = {d['job']: d for d in (json.loads(f.read_text()) for f in sorted(pathlib.Path(sys.argv[1]).glob('**/rows-*.json')))}
rows = {j: d['rows'] for j, d in jobs.items()}
planned, measured = sum(d['planned'] for d in jobs.values()), sum(len(r) for r in rows.values())
wrong = sum(v['result'] != v['want'] for r in rows.values() for v in r.values())
out = ['## Result', '', 'Jobs planned %s, there %d. Connections and starts planned %d, measured %d, not as the rule says %d.' % (sys.argv[2], len(jobs), planned, measured, wrong), '',
       '### Who decides on the group', '', 'JDK 25. Both sides allow the hybrid and x25519. The client sends key shares for both.', '',
       '| `tlsNamedGroups` | Port | TLS engine | client prefers the hybrid | client prefers x25519 |', '|---|---|---|---|---|']
ENGINES = [('branch-25-default', 'OpenSSL', 'binary'), ('branch-25-default', 'Conscrypt', 'web'), ('branch-25-Conscrypt', 'Conscrypt', 'binary'), ('branch-25-JDK', 'JDK', 'binary'), ('branch-25-JDK', 'JDK', 'web')]
for l in (H + ',' + X, X + ',' + H):
    for job, engine, port in ENGINES:
        out.append('| `%s` | %s | %s | %s | %s |' % (l, port, engine, *(rows[job]['[%s], %s port, %s <- OpenSSL, %s' % (l, port, engine, o)]['result'] for o in ('hybrid first', 'x25519 first'))))
    for engine, binary, web in (('default', 'OpenSSL', 'Conscrypt'), ('JDK', 'JDK', 'JDK')):
        for port, name in (('binary', binary), ('web', web)):
            out.append('| `%s` | %s, proxy | %s | %s | %s |' % (l, port, name, *(rows['proxies-25']['proxy, %s, [%s], %s port, %s <- OpenSSL, %s' % (engine, l, port, name, o)]['result'] for o in ('hybrid first', 'x25519 first'))))
c = rows['clients']
out += ['', '### Released clients with their own defaults, against a broker of the branch', '', '| Client | setting not set | `%s` | `%s,%s` | the same, JDK engine |' % (H, H, X), '|---|---|---|---|---|']
out += ['| %s | %s |' % (n, ' | '.join(c['[%s] <- %s' % (l, n)]['result'] for l in ('not set', H, H + ',' + X, H + ',' + X + ', JDK engine'))) for n in dict.fromkeys(k.split(' <- ')[1] for k in c if ' <- ' in k)]
out += ['', '### Starts', '', '| Job | `tlsNamedGroups` | Broker | Log |', '|---|---|---|---|']
out += ['| %s | `%s` | %s | %s |' % (j, k[1:-1], v['result'], '<br>'.join(l[:230] for l in v['log'][:2])) for j, r in rows.items() if j.startswith('branch') for k, v in r.items() if ' <- ' not in k and v.get('log')]
print('\n'.join(out))
if p := os.environ.get('GITHUB_STEP_SUMMARY'): open(p, 'a').write('\n'.join(out) + '\n')
sys.exit(0 if len(jobs) == int(sys.argv[2]) and planned == measured and not wrong else 1)
