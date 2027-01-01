"""Starts a broker for each TLS engine and each value of tlsNamedGroups and records the group it agrees on. usage: brokers.py JOB all|lists ENGINE..."""
import subprocess, sys
from common import PKI, WORK, HERE, Relay, Rows, Server, openssl
from cases import ENGINES, LISTS, ODD, OFFERS, OWN, SHORT, TLS

rows, everything = Rows(sys.argv[1]), sys.argv[2] == 'all'


def ask(engine, text, offers):
    for port, number, name in (('binary', 6651, ENGINES[engine][1]), ('web', 8443, ENGINES[engine][2])):
        for offer in offers: rows.add('%s: %s port, %s, [%s] <- OpenSSL, %s' % (engine, port, name, text, offer), openssl(number, *OFFERS[offer]))


def own_clients(engine, text):
    relays = [Relay(6651 if kind == 'client' else 8443) for kind, _, _ in OWN]
    lines = ['%d %s %s://localhost:%d %s %s' % (i, k, 'pulsar+ssl' if k == 'client' else 'https', r.port, e, g) for i, ((k, e, g), r) in enumerate(zip(OWN, relays))]
    r = subprocess.run(['java', '-cp', '%s/lib/*:%s' % (WORK / 'server', WORK / 'classes'), 'Own', PKI / 'ca.crt'], input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=600)
    (WORK / 'own.log').open('a').write(r.stdout + r.stderr)
    said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
    for i, ((k, e, g), relay) in enumerate(zip(OWN, relays)):
        wire = relay.first(); relay.close()
        port, name = ('binary', ENGINES[engine][1]) if k == 'client' else ('web', ENGINES[engine][2])
        rows.add('%s: %s port, %s, [%s] <- own %s, %s, [%s]' % (engine, port, name, text, k, {'-': 'default engine'}.get(e, e), '' if g == '-' else g),
                 '%s, %s' % (wire['server'], said.get(str(i), 'no answer').split(':')[0]), offers=','.join(wire['offers']), shares=','.join(wire['shares']))


def broker(engine, settings, text, offers, own):
    s = Server(WORK / 'server', 'standalone', TLS | ENGINES[engine][0] | settings, (6651, 8443))
    rows.add('%s: [%s]' % (engine, text), 'starts' if s.started else 'does not start', log=s.says('amed groups') if text else '')
    if s.started:
        ask(engine, text, offers)
        if own: own_clients(engine, text)
    s.stop()


if everything: subprocess.run(['javac', '-cp', '%s/lib/*' % (WORK / 'server'), '-d', WORK / 'classes', HERE / 'Own.java'], check=True)
for engine in sys.argv[3:]:
    for groups in LISTS: broker(engine, {'tlsNamedGroups': groups}, groups, OFFERS, everything and groups)
    for settings, text in ODD if everything else []: broker(engine, settings, text, SHORT, False)
rows.end()
