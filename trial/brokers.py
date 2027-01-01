"""Starts a broker with one TLS listener for each value of ssl.named.groups and records the group that it agrees on. usage: brokers.py JOB"""
import subprocess, sys
from common import PKI, WORK, Broker, Relay, Rows, openssl

H, X = 'X25519MLKEM768', 'x25519'
rows = Rows(sys.argv[1])
SSL = {'ssl.keystore.type': 'PKCS12', 'ssl.keystore.location': PKI / 'srv.p12', 'ssl.keystore.password': 'changeit', 'ssl.truststore.type': 'PEM', 'ssl.truststore.location': PKI / 'ca.crt'}
ONE = {k: 1 for k in ('offsets.topic.replication.factor', 'transaction.state.log.replication.factor', 'transaction.state.log.min.isr', 'share.coordinator.state.topic.replication.factor', 'share.coordinator.state.topic.min.isr')}
# listener: its groups (None: not set), its other settings
LISTENERS = {'unset': (None, {}), 'hybrid': (H, {'ssl.enabled.protocols': 'TLSv1.3'}), 'hybridand12': (H, {}), 'hybridfirst': (H + ',' + X, {}), 'classicalfirst': (X + ',' + H, {}),
             'classical': (X + ',secp256r1', {}), 'wrongclassical': (H + ',x25591', {}), 'wronghybrid': ('X25519MLKEM786,' + X, {}), 'wrong': ('X25519MLKEM786', {})}
# What the OpenSSL client offers. A star means that the key share of this group is sent at once; without a star only the first one is.
OFFERS = {'hybrid first': ['-tls1_3', '-groups', '*%s:*X25519' % H], 'x25519 first': ['-tls1_3', '-groups', '*X25519:*' + H], 'x25519 first, key share for it only': ['-tls1_3', '-groups', 'X25519:' + H],
          'hybrid only': ['-tls1_3', '-groups', H], 'x25519 only': ['-tls1_3', '-groups', 'X25519'], 'secp256r1 only': ['-tls1_3', '-groups', 'P-256'], 'TLS 1.2 only': ['-tls1_2']}
OWN = [(provider, groups) for provider in ('JDK', 'Conscrypt') for groups in ('-', H + ',' + X, X + ',' + H, X)]


def settings(names, inter, more):
    """names: listener -> port. All are TLS listeners, next to one without TLS for the broker itself and one for the controller."""
    all_ = {'CONTROLLER': 9094, 'PLAIN': 9092} | {n.upper(): p for n, p in names.items()}
    url = lambda d: ','.join('%s://localhost:%d' % kv for kv in d.items())
    return {'process.roles': 'broker,controller', 'node.id': 1, 'controller.quorum.voters': '1@localhost:9094', 'controller.listener.names': 'CONTROLLER', 'listeners': url(all_),
            'advertised.listeners': url({k: v for k, v in all_.items() if k != 'CONTROLLER'}), 'inter.broker.listener.name': inter,
            'listener.security.protocol.map': ','.join('%s:%s' % (n, 'PLAINTEXT' if n in ('CONTROLLER', 'PLAIN') else 'SSL') for n in all_)} | ONE | SSL | more


def own_clients(title, port):
    relays = [Relay(port) for _ in OWN]
    r = subprocess.run(['java', '-cp', '%s/libs/*' % (WORK / 'server'), 'Own', PKI / 'ca.crt'], capture_output=True, text=True, timeout=600,
                       input=''.join('%d localhost:%d %s %s\n' % (i, r.port, *c) for i, (c, r) in enumerate(zip(OWN, relays))))
    (WORK / 'own.log').open('a').write(r.stdout + r.stderr)
    said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
    for i, ((provider, groups), relay) in enumerate(zip(OWN, relays)):
        wire = relay.first(); relay.close()
        rows.add('%s <- own client, %s, [%s]' % (title, provider, '' if groups == '-' else groups), '%s, %s' % (wire['server'], said.get(str(i), 'no answer').split(':')[0]),
                 offers=','.join(wire['offers']), shares=','.join(wire['shares']), said=said.get(str(i), '')[:160])


for provider in ('JDK', 'Conscrypt'):
    more = {'security.providers': 'ConscryptCreator', 'ssl.provider': 'Conscrypt'} if provider == 'Conscrypt' else {}
    ports = {n: 9101 + i for i, n in enumerate(LISTENERS)}
    for n, (groups, extra) in LISTENERS.items(): more |= {'listener.name.%s.%s' % (n, k): v for k, v in ({} if groups is None else {'ssl.named.groups': groups} | extra).items()}
    b = Broker(settings(ports, 'PLAIN', more), list(ports.values()))
    rows.add('%s: broker with a list for each listener' % provider, 'starts' if b.started else 'does not start', log=b.says('ConfigException', 'named.groups')[:6])
    for n, (groups, extra) in LISTENERS.items() if b.started else []:
        title = '%s: listener [%s]%s' % (provider, groups or '', ' with TLSv1.3 only' if extra else '')
        for offer, o in OFFERS.items(): rows.add('%s <- OpenSSL, %s' % (title, offer), openssl(ports[n], *o))
        if n in ('unset', 'hybrid', 'hybridfirst', 'classicalfirst'): own_clients(title, ports[n])
    b.stop()

# The setting for the whole broker, as the documentation shows it. The broker also uses this listener for its own connections.
for groups in (H + ',' + X, X + ',' + H):
    b = Broker(settings({'all': 9101}, 'ALL', {'ssl.named.groups': groups}), [9101])
    rows.add('JDK: broker with ssl.named.groups=%s' % groups, 'starts' if b.started else 'does not start', log=b.says('ConfigException', 'ssl.named.groups')[:6])
    for offer, o in OFFERS.items() if b.started else []: rows.add('JDK: ssl.named.groups=%s <- OpenSSL, %s' % (groups, offer), openssl(9101, *o))
    if b.started: own_clients('JDK: ssl.named.groups=%s' % groups, 9101)
    b.stop()
rows.end()
