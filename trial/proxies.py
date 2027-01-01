"""Starts a broker that accepts only the hybrid, and in front of it a proxy for each engine and list. usage: proxies.py JOB"""
import subprocess, sys
from common import PKI, WORK, HERE, Relay, Rows, Server, openssl
from cases import ENGINES, H, OFFERS, TLS, X

rows = Rows(sys.argv[1])
subprocess.run(['javac', '-cp', '%s/lib/*' % (WORK / 'server'), '-d', WORK / 'classes', HERE / 'Own.java'], check=True)
broker = Server(WORK / 'server', 'standalone', TLS | {'tlsNamedGroups': H}, (6651, 8443))
rows.add('broker, [%s]' % H, 'starts' if broker.started else 'does not start')
PROXY = {k: TLS[k] for k in ('tlsCertificateFilePath', 'tlsKeyFilePath', 'tlsTrustCertsFilePath', 'advertisedAddress')} | {
    'servicePort': '', 'servicePortTls': 6661, 'webServicePort': '', 'webServicePortTls': 8453, 'clusterName': 'standalone', 'brokerProxyAllowedTargetPorts': '6651',
    'brokerServiceURLTLS': 'pulsar+ssl://localhost:6651', 'brokerWebServiceURLTLS': 'https://localhost:8443', 'tlsEnabledWithBroker': 'true', 'brokerClientTrustCertsFilePath': PKI / 'ca.crt'}
for engine in ENGINES:
    for groups in (H, H + ',' + X, X + ',' + H):
        s = Server(WORK / 'server', 'proxy', PROXY | ENGINES[engine][0] | {'tlsNamedGroups': groups}, (6661, 8453))
        rows.add('proxy, %s, [%s]' % (engine, groups), 'starts' if s.started else 'does not start', log=s.says('named groups', 'NamedGroups'))
        if s.started:
            for port, number, name in (('binary', 6661, ENGINES[engine][1]), ('web', 8453, ENGINES[engine][2])):
                for offer in OFFERS: rows.add('%s port of the proxy, %s, [%s] <- OpenSSL, %s' % (port, name, groups, offer), openssl(number, *OFFERS[offer]))
            a, b = Relay(6661), Relay(8453)
            r = subprocess.run(['java', '-cp', '%s/lib/*:%s' % (WORK / 'server', WORK / 'classes'), 'Own', PKI / 'ca.crt'], capture_output=True, text=True, timeout=300,
                               input='0 client pulsar+ssl://localhost:%d - -\n1 admin https://localhost:%d - -\n' % (a.port, b.port))
            said = dict(l[5:].split(' ', 1) for l in r.stdout.splitlines() if l.startswith('CASE '))
            rows.add('proxy, %s, [%s] <- own client with its defaults, through the proxy to the broker' % (engine, groups), '%s, %s' % (a.first()['server'], said.get('0', 'no answer')))
            rows.add('proxy, %s, [%s] <- own admin client with its defaults, through the proxy to the broker' % (engine, groups), '%s, %s' % (b.first()['server'], said.get('1', 'no answer')))
            a.close(); b.close()
        s.stop()
broker.stop()
rows.end()
