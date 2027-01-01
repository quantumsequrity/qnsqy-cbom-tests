"""The released clients of each language, with their own defaults, against a broker of the branch. usage: clients.py JOB"""
import os, subprocess, sys
from common import PKI, WORK, Relay, Rows, Server
from cases import ENGINES, H, TLS, X

C, CA = WORK / 'clients', str(PKI / 'ca.crt')
java = lambda v, *options: [os.environ['JAVA_HOME_21_X64'] + '/bin/java', *options, '-cp', '%s/java-%s/lib/*:%s/java-%s' % (C, v, C, v), 'Released']
cpp, python, node = (lambda v: [C / ('cpp-' + v) / 'client']), (lambda v: [C / ('python-' + v) / 'bin/python', 'trial/clients/client.py']), (lambda v: ['node', C / ('node-' + v) / 'client.js'])
in_debian = ['docker', 'run', '--rm', '--network', 'host', '-v', '%s:%s:ro' % (WORK, WORK), 'debian13']
# What a client agrees on with a broker that allows everything: the hybrid, x25519, or x25519 in TLS 1.2
HYBRID, CLASSICAL, TLS12 = H, X, 'TLS 1.2 ' + X
CLIENTS = {'Java 5.0.2': (java('5.0.2'), HYBRID), 'Java 4.2.6': (java('4.2.6'), HYBRID), 'Java 4.2.5': (java('4.2.5'), CLASSICAL), 'Java 4.1.3': (java('4.1.3'), CLASSICAL), 'Java 4.0.15': (java('4.0.15'), CLASSICAL),
           'Java 4.0.15 with -Djdk.tls.namedGroups=%s,%s' % (H, X): (java('4.0.15', '-Djdk.tls.namedGroups=%s,%s' % (H, X)), HYBRID),
           'C++ 4.2.0': (cpp('4.2.0'), HYBRID), 'C++ 4.0.1': (cpp('4.0.1'), HYBRID), 'C++ 4.0.0': (cpp('4.0.0'), TLS12),
           'Python 3.13.0': (python('3.13.0'), HYBRID), 'Python 3.10.0': (python('3.10.0'), HYBRID), 'Python 3.9.0': (python('3.9.0'), TLS12),
           'Node.js 1.18.0': (node('1.18.0'), HYBRID), 'Node.js 1.17.0': (node('1.17.0'), HYBRID), 'Node.js 1.16.0': (node('1.16.0'), TLS12),
           'Go 0.21.0': ([C / 'go/client'], HYBRID),
           'DotPulsar 6.0.1, OpenSSL 3.5': ([*in_debian, C / 'dotnet/out/client'], HYBRID), 'DotPulsar 6.0.1, OpenSSL 3.0': ([C / 'dotnet/out/client'], CLASSICAL),
           'Rust 6.9.1, OpenSSL 3.5': ([*in_debian, C / 'rust-native/target/release/client'], HYBRID), 'Rust 6.9.1, OpenSSL 3.0': ([C / 'rust-native/target/release/client'], CLASSICAL),
           'Rust 6.9.1, rustls with aws-lc-rs': ([C / 'rust-aws-lc-rs/target/release/client'], HYBRID), 'Rust 6.9.1, rustls with ring': ([C / 'rust-ring/target/release/client'], CLASSICAL)}
BROKERS = {'not set': ('default', ''), H: ('default', H), H + ',' + X: ('default', H + ',' + X), H + ',' + X + ', JDK engine': ('JDK', H + ',' + X)}
rows = Rows(sys.argv[1], len(BROKERS) * (1 + len(CLIENTS)))
for text, (engine, groups) in BROKERS.items():
    s = Server(WORK / 'server', 'standalone', TLS | ENGINES[engine][0] | {'tlsNamedGroups': groups}, (6651, 8443))
    rows.add('[%s]' % text, s.state, 'starts')
    for name, (command, best) in CLIENTS.items() if s.started else []:
        relay = Relay(6651)
        try: r = subprocess.run([*map(str, command), 'pulsar+ssl://localhost:%d' % relay.port, CA], capture_output=True, text=True, timeout=60); out = (r.stdout + r.stderr).splitlines()
        except subprocess.TimeoutExpired: out = ['FAIL no end after 60 seconds']
        wire = relay.first(); relay.close()
        rows.add('[%s] <- %s' % (text, name), '%s, %s' % (wire['server'].split(' (')[0].replace('asked again, ', ''), 'sent' if any(l.startswith('sent') for l in out) else 'not sent'),
                 'refused, not sent' if groups == H and best != HYBRID else best + ', sent', offers=' '.join(wire['offers']), shares=' '.join(wire['shares']), said=next((l[:120] for l in out if 'FAIL' in l), ''))
    s.stop()
rows.end()
