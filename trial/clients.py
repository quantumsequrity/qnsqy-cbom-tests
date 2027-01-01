"""The released clients of each language against a broker with three values of tlsNamedGroups. usage: clients.py JOB"""
import os, subprocess, sys
from common import PKI, WORK, Relay, Rows, Server
from cases import H, TLS, X

C, CA = WORK / 'clients', str(PKI / 'ca.crt')
java = os.environ['JAVA_HOME_21_X64'] + '/bin/java'
in_debian = ['docker', 'run', '--rm', '--network', 'host', '-v', '%s:%s:ro' % (WORK, WORK), 'debian13']
CLIENTS = {'Java ' + v: [java, '-cp', '%s/java-%s/lib/*:%s/java-%s' % (C, v, C, v), 'Released'] for v in os.environ['V_JAVA'].split()}
CLIENTS |= {'Java 4.0.15 with -Djdk.tls.namedGroups=%s,%s' % (H, X): [java, '-Djdk.tls.namedGroups=%s,%s' % (H, X), *CLIENTS['Java 4.0.15'][1:]]}
CLIENTS |= {'C++ ' + v: [C / ('cpp-' + v) / 'client'] for v in os.environ['V_CPP'].split()}
CLIENTS |= {'Python ' + v: [C / ('python-' + v) / 'bin/python', 'trial/clients/client.py'] for v in os.environ['V_PYTHON'].split()}
CLIENTS |= {'Node.js ' + v: ['node', C / ('node-' + v) / 'client.js'] for v in os.environ['V_NODE'].split()}
CLIENTS |= {'Go ' + os.environ['V_GO']: [C / 'go/client']}
CLIENTS |= {'DotPulsar 6.0.1, OpenSSL 3.0': [C / 'dotnet/out/client'], 'DotPulsar 6.0.1, OpenSSL 3.5': [*in_debian, C / 'dotnet/out/client']}
CLIENTS |= {'Rust 6.9.1, OpenSSL 3.0': [C / 'rust-native/target/release/client'], 'Rust 6.9.1, OpenSSL 3.5': [*in_debian, C / 'rust-native/target/release/client']}
CLIENTS |= {'Rust 6.9.1, rustls with ' + f: [C / ('rust-' + f) / 'target/release/client'] for f in ('aws-lc-rs', 'ring')}
rows = Rows(sys.argv[1])
for groups in ('', H, H + ',' + X):
    s = Server(WORK / 'server', 'standalone', TLS | {'tlsNamedGroups': groups}, (6651, 8443))
    rows.add('[%s]' % groups, s.state)
    for name, command in CLIENTS.items():
        relay = Relay(6651)
        try: r = subprocess.run([*map(str, command), 'pulsar+ssl://localhost:%d' % relay.port, CA], capture_output=True, text=True, timeout=60); out = r.stdout + r.stderr
        except subprocess.TimeoutExpired as e: out = 'FAIL no end after 60 seconds'
        wire = relay.first(); relay.close()
        fail = [l for l in out.splitlines() if 'FAIL' in l]
        rows.add('[%s] <- %s' % (groups, name), '%s, %s' % (wire['server'], 'sent' if any(l.startswith('sent') for l in out.splitlines()) else 'not sent'),
                 offers=','.join(wire['offers']), shares=','.join(wire['shares']), said=(fail or [''])[0][:120])
    s.stop()
rows.end()
