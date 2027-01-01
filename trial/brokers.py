"""Starts brokers with TLS listeners and compares the group of each connection with the rule. usage: brokers.py JOB branch|trunk JAVA"""
import subprocess, sys
from common import PKI, WORK, Broker, Relay, Rows, openssl
from cases import H, LISTENERS, OFFERS, OWN, P, X, known, rule

job, code, java = sys.argv[1], sys.argv[2], int(sys.argv[3])
SSL = {'ssl.keystore.type': 'PKCS12', 'ssl.keystore.location': PKI / 'srv.p12', 'ssl.keystore.password': 'changeit', 'ssl.truststore.type': 'PEM', 'ssl.truststore.location': PKI / 'ca.crt'}
ONE = {k: 1 for k in ('offsets.topic.replication.factor', 'transaction.state.log.replication.factor', 'transaction.state.log.min.isr', 'share.coordinator.state.topic.replication.factor', 'share.coordinator.state.topic.min.isr')}
PROVIDERS = {'JDK': {}, 'Conscrypt': {'security.providers': 'ConscryptCreator', 'ssl.provider': 'Conscrypt'}}
ONE_LIST = [[H, X], [X, H]]  # the setting for the whole broker, as the documentation shows it
WITH_OWN = ('unset', 'hybrid', 'hybridfirst', 'classicalfirst')


def settings(names, inter, more):
    """names: listener -> port. All are TLS listeners, next to one without TLS for the broker itself and one for the controller."""
    all_ = {'CONTROLLER': 9094, 'PLAIN': 9092} | {n.upper(): p for n, p in names.items()}
    url = lambda d: ','.join('%s://localhost:%d' % kv for kv in d.items())
    return {'process.roles': 'broker,controller', 'node.id': 1, 'controller.quorum.voters': '1@localhost:9094', 'controller.listener.names': 'CONTROLLER', 'listeners': url(all_),
            'advertised.listeners': url({k: v for k, v in all_.items() if k != 'CONTROLLER'}), 'inter.broker.listener.name': inter,
            'listener.security.protocol.map': ','.join('%s:%s' % (n, 'PLAINTEXT' if n in ('CONTROLLER', 'PLAIN') else 'SSL') for n in all_)} | ONE | SSL | more


def allowed(provider, groups): return known(provider, java, groups if code == 'branch' else [])  # trunk does not know the setting


def ask(title, port, provider, groups, only13):
    for offer, (options, offered, shares) in OFFERS.items():
        rows.add('%s <- OpenSSL, %s' % (title, offer), openssl(port, *options), rule(provider, allowed(provider, groups), offered, shares, only13))


def own_clients(title, port, provider, groups):
    relays = [Relay(port) for _ in OWN]
    r = subprocess.run(['java', '-cp', '%s/libs/*' % (WORK / 'server'), 'Own', PKI / 'ca.crt'], capture_output=True, text=True, timeout=600,
                       input=''.join('%d localhost:%d %s %s\n' % (i, r.port, p, ','.join(g) or '-') for i, ((p, g), r) in enumerate(zip(OWN, relays))))
    said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
    for i, ((p, g), relay) in enumerate(zip(OWN, relays)):
        wire = relay.first(); relay.close()
        # The client should offer its own list, in its order, and the broker should answer by the rule.
        offer = known(p, java, g if code == 'branch' else [])
        want = rule(provider, allowed(provider, groups), offer, offer[:2])
        rows.add('%s <- own producer, %s, [%s]' % (title, p, ','.join(g) or 'not set'),
                 'offers %s: %s, %s' % (' '.join(wire['offers'][:len(offer)]), wire['server'].split(' (')[0], said.get(str(i), 'no answer').split(':')[0]),
                 'offers %s: %s, %s' % (' '.join(offer), want, 'failed' if want == 'refused' else 'sent'), shares=' '.join(wire['shares']))


able = code == 'trunk' or java >= 20  # Java 17 cannot set the groups, the broker of the branch says so and stops
state = 'starts' if able else 'stops with code 1'
rows = Rows(job, len(PROVIDERS) * (1 + able * (len(LISTENERS) * len(OFFERS) + len(WITH_OWN) * len(OWN))) + len(ONE_LIST) * (1 + able * (len(OFFERS) + len(OWN))))
for provider, more in PROVIDERS.items():
    ports = {n: 9101 + i for i, n in enumerate(LISTENERS)}
    own = {'listener.name.%s.ssl.named.groups' % n: ','.join(groups) for n, (groups, _) in LISTENERS.items() if groups} | {'listener.name.%s.ssl.enabled.protocols' % n: 'TLSv1.3' for n, (_, only13) in LISTENERS.items() if only13}
    b = Broker(settings(ports, 'PLAIN', more | own), list(ports.values()))
    rows.add('%s: one broker with a list for each listener' % provider, b.state, state, log=b.says('ConfigException')[:2])
    for n, (groups, only13) in LISTENERS.items() if b.started else []:
        title = '%s: [%s]%s' % (provider, ','.join(groups) or 'not set', ' with TLSv1.3 only' if only13 else '')
        ask(title, ports[n], provider, groups, only13)
        if n in WITH_OWN: own_clients(title, ports[n], provider, groups)
    b.stop()
for groups in ONE_LIST:  # the broker also uses this listener for its own connections
    title = 'JDK: ssl.named.groups=%s' % ','.join(groups)
    b = Broker(settings({'all': 9101}, 'ALL', {'ssl.named.groups': ','.join(groups)}), [9101])
    rows.add(title, b.state, state, log=b.says('ConfigException')[:2])
    if b.started: ask(title, 9101, 'JDK', groups, False); own_clients(title, 9101, 'JDK', groups)
    b.stop()
rows.end()
