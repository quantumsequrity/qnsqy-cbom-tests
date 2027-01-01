"""Starts a broker for each value of tlsNamedGroups and compares the group of each connection with the rule. usage: brokers.py JOB branch|master JAVA ENGINE"""
import subprocess, sys
from common import PKI, WORK, HERE, Relay, Rows, Server, openssl
from cases import ENGINES, H, LISTS, ODD, OFFERS, OWN, P, SHORT, TLS, X, known, rule

job, code, java, engine = sys.argv[1:]
java, branch, (base, binary, web) = int(java), code == 'branch', ENGINES[engine]
# settings, text, list of the binary port, list of the web port, offers, with the own clients?
SERVERS = [({'tlsNamedGroups': ','.join(l)}, ','.join(l) or 'not set', l, l, OFFERS, branch and l) for l in LISTS]
if branch:
    SERVERS += [({'tlsNamedGroups': ','.join(l)}, ','.join(l), l, l, SHORT, False) for l in ODD]
    SERVERS += [({'tlsNamedGroups': H, 'tlsProtocols': 'TLSv1.3,TLSv1.2'}, H + ', tlsProtocols=TLSv1.3,TLSv1.2', None, None, SHORT, False),
                ({'tlsNamedGroups': ','.join([X, P]), 'webServiceTlsNamedGroups': H}, ','.join([X, P]) + ', webServiceTlsNamedGroups=' + H, [X, P], [H], SHORT, False)]


def plan(server):
    """The ports with what they should allow, and whether the broker should start. A broker of master does not know the setting."""
    _, _, a, b, _, _ = server
    if not branch: return [('binary', 6651, binary, [H, X, P]), ('web', 8443, web, [H, X, P])], True
    if a is None: return [], False  # only hybrids, but TLS 1.2 asked for
    ports = [('binary', 6651, binary, known(binary, java, a)), ('web', 8443, web, known(web, java, b))]
    return ports, all(allowed for *_, allowed in ports)


def own_clients(text, ports):
    relays = [Relay(ports[kind == 'admin'][1]) for kind, _, _ in OWN]
    lines = ['%d %s %s://localhost:%d %s %s' % (i, k, 'pulsar+ssl' if k == 'client' else 'https', r.port, '-' if e == 'default' else e, ','.join(g) or '-') for i, ((k, e, g), r) in enumerate(zip(OWN, relays))]
    r = subprocess.run(['java', '-cp', '%s/lib/*:%s' % (WORK / 'server', WORK / 'classes'), 'Own', PKI / 'ca.crt'], input='\n'.join(lines) + '\n', capture_output=True, text=True, timeout=600)
    said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
    for i, ((kind, e, groups), relay) in enumerate(zip(OWN, relays)):
        port, _, server, allowed = ports[kind == 'admin']
        wire = relay.first(); relay.close()
        # The client should offer its own list, in its order, and the server should answer by the rule.
        offer = known('JDK' if e == 'JDK' else 'OpenSSL', java, groups)
        want = rule(server, allowed, offer, offer[:2])
        rows.add('[%s], %s port, %s <- own %s, %s engine, [%s]' % (text, port, server, kind, e, ','.join(groups) or 'not set'),
                 'offers %s: %s, %s' % (' '.join(wire['offers'][:len(offer)]), wire['server'].split(' (')[0], said.get(str(i), 'no answer').split(':')[0]),
                 'offers %s: %s, %s' % (' '.join(offer), want, 'failed' if want == 'refused' else 'sent' if kind == 'client' else 'answered'), shares=' '.join(wire['shares']))


planned = sum(1 + plan(s)[1] * (2 * len(s[4]) + (len(OWN) if s[5] else 0)) for s in SERVERS)
rows = Rows(job, planned)
if branch: subprocess.run(['javac', '-cp', '%s/lib/*' % (WORK / 'server'), '-d', WORK / 'classes', HERE / 'Own.java'], check=True)
for server in SERVERS:
    settings, text, _, _, offers, own = server
    ports, starts = plan(server)
    s = Server(WORK / 'server', 'standalone', TLS | base | settings, (6651, 8443))
    rows.add('[%s]' % text, s.state, 'starts' if starts else 'stops with code 1', log=s.says('amed groups'))
    if s.started and starts:
        for port, number, name, allowed in ports:
            for offer in offers:
                options, groups, shares = OFFERS[offer]
                rows.add('[%s], %s port, %s <- OpenSSL, %s' % (text, port, name, offer), openssl(number, *options), rule(name, allowed, groups, shares))
        if own: own_clients(text, ports)
    s.stop()
rows.end()
