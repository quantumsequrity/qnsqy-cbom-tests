"""Starts a broker that accepts only the hybrid, and in front of it a proxy for each engine and list. usage: proxies.py JOB JAVA"""
import subprocess, sys
from common import PKI, WORK, HERE, Relay, Rows, Server, openssl
from cases import ENGINES, H, OFFERS, P, TLS, X, known, rule

java = int(sys.argv[2])
PROXY = {k: TLS[k] for k in ('tlsCertificateFilePath', 'tlsKeyFilePath', 'tlsTrustCertsFilePath', 'advertisedAddress')} | {
    'servicePort': '', 'servicePortTls': 6661, 'webServicePort': '', 'webServicePortTls': 8453, 'clusterName': 'standalone', 'brokerProxyAllowedTargetPorts': '6651',
    'brokerServiceURLTLS': 'pulsar+ssl://localhost:6651', 'brokerWebServiceURLTLS': 'https://localhost:8443', 'tlsEnabledWithBroker': 'true', 'brokerClientTrustCertsFilePath': PKI / 'ca.crt'}
PROXIES = [(engine, l, [('binary', 6661, b, known(b, java, l)), ('web', 8453, w, known(w, java, l))]) for engine, (_, b, w) in ENGINES.items() for l in ([H], [H, X], [X, H])]
rows = Rows(sys.argv[1], 1 + sum(1 + all(a for *_, a in ports) * (2 * len(OFFERS) + 2) for _, _, ports in PROXIES))
subprocess.run(['javac', '-cp', '%s/lib/*' % (WORK / 'server'), '-d', WORK / 'classes', HERE / 'Own.java'], check=True)
broker = Server(WORK / 'server', 'standalone', TLS | {'tlsNamedGroups': H}, (6651, 8443))
rows.add('the broker behind the proxies, [%s]' % H, broker.state, 'starts')
for engine, groups, ports in PROXIES:
    text, starts = ','.join(groups), all(a for *_, a in ports)
    s = Server(WORK / 'server', 'proxy', PROXY | ENGINES[engine][0] | {'tlsNamedGroups': text}, (6661, 8453))
    rows.add('proxy, %s, [%s]' % (engine, text), s.state, 'starts' if starts else 'stops with code 1', log=s.says('amed groups'))
    if s.started and starts:
        for port, number, name, allowed in ports:
            for offer, (options, offered, shares) in OFFERS.items():
                rows.add('proxy, %s, [%s], %s port, %s <- OpenSSL, %s' % (engine, text, port, name, offer), openssl(number, *options), rule(name, allowed, offered, shares))
        relays = [Relay(number) for _, number, _, _ in ports]
        r = subprocess.run(['java', '-cp', '%s/lib/*:%s' % (WORK / 'server', WORK / 'classes'), 'Own', PKI / 'ca.crt'], capture_output=True, text=True, timeout=300,
                           input='0 client pulsar+ssl://localhost:%d - -\n1 admin https://localhost:%d - -\n' % tuple(x.port for x in relays))
        said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
        # The proxy forwards admin requests with the JDK engine. On Java 21 that one has no hybrid, so the broker refuses it.
        for i, (kind, answer) in enumerate((('client', 'sent'), ('admin', 'answered' if java > 21 else 'failed: HTTP 502'))):
            port, _, name, allowed = ports[i]
            rows.add('proxy, %s, [%s], %s port, %s <- own %s, through the proxy to the broker' % (engine, text, port, name, kind),
                     '%s, %s' % (relays[i].first()['server'], said.get(str(i), 'no answer').split(' {')[0]), '%s, %s' % (rule(name, allowed, [H, X, P], [H, X]), answer))
            relays[i].close()
    s.stop()
broker.stop()
rows.end()
