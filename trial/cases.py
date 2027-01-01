"""The engines, the lists and the offers that brokers.py and proxies.py go through."""
from common import PKI

H, X = 'X25519MLKEM768', 'x25519'
TLS = {'brokerServicePortTls': 6651, 'webServicePortTls': 8443, 'tlsCertificateFilePath': PKI / 'srv.crt', 'tlsKeyFilePath': PKI / 'srv.key', 'tlsTrustCertsFilePath': PKI / 'ca.crt', 'advertisedAddress': 'localhost'}
# name: the settings, the engine of the binary port, the engine of the web port
ENGINES = {'default': ({}, 'OpenSSL', 'Conscrypt'),
           'JDK': ({'tlsProvider': 'JDK', 'webServiceTlsProvider': 'SunJSSE'}, 'JDK', 'JDK'),
           'Conscrypt': ({'tlsProvider': 'Conscrypt', 'webServiceTlsProvider': 'Conscrypt'}, 'Conscrypt', 'Conscrypt')}
LISTS = ['', H, H + ',' + X, X + ',' + H, X + ',secp256r1']
# A wrong name, a hybrid that not every engine has, a list of hybrids only together with TLS 1.2, a list of its own for the web port.
ODD = [({'tlsNamedGroups': g}, g) for g in (H + ',x25591', 'X25519MLKEM786,' + X, 'X25519MLKEM786', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'SecP384r1MLKEM1024,' + H)]
ODD += [({'tlsNamedGroups': H, 'tlsProtocols': 'TLSv1.3,TLSv1.2'}, H + ' with tlsProtocols=TLSv1.3,TLSv1.2'),
        ({'tlsNamedGroups': X + ',secp256r1', 'webServiceTlsNamedGroups': H}, X + ',secp256r1 and webServiceTlsNamedGroups=' + H)]
# What the OpenSSL client offers. A star means that the key share of this group is sent at once; without a star only the first one is.
OFFERS = {'hybrid first': ['-tls1_3', '-groups', '*%s:*X25519' % H], 'x25519 first': ['-tls1_3', '-groups', '*X25519:*' + H], 'x25519 first, key share for it only': ['-tls1_3', '-groups', 'X25519:' + H],
          'hybrid only': ['-tls1_3', '-groups', H], 'x25519 only': ['-tls1_3', '-groups', 'X25519'], 'secp256r1 only': ['-tls1_3', '-groups', 'P-256'], 'TLS 1.2 only': ['-tls1_2']}
SHORT = ['hybrid only', 'x25519 only', 'TLS 1.2 only']
# The Java client and the admin client of the same commit: kind, engine, groups. A dash keeps the default.
OWN = [(kind, engine, groups) for kind in ('client', 'admin') for engine in ('-', 'JDK', 'Conscrypt') for groups in ('-', X + ',' + H, X)]
