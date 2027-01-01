"""The engines, the lists, the offers, and the rule that every measured result is compared with."""
from common import PKI

H, H256, H384, X, P = 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'x25519', 'secp256r1'
TLS = {'brokerServicePortTls': 6651, 'webServicePortTls': 8443, 'tlsCertificateFilePath': PKI / 'srv.crt', 'tlsKeyFilePath': PKI / 'srv.key', 'tlsTrustCertsFilePath': PKI / 'ca.crt', 'advertisedAddress': 'localhost'}
# name: the settings, the engine of the binary port, the engine of the web port
ENGINES = {'default': ({}, 'OpenSSL', 'Conscrypt'),
           'JDK': ({'tlsProvider': 'JDK', 'webServiceTlsProvider': 'SunJSSE'}, 'JDK', 'JDK'),
           'Conscrypt': ({'tlsProvider': 'Conscrypt', 'webServiceTlsProvider': 'Conscrypt'}, 'Conscrypt', 'Conscrypt')}
# The values of tlsNamedGroups. The empty one keeps the setting as it is delivered.
LISTS = [[], [H], [H, X], [X, H], [X, P]]
# Names that are wrong or that not every engine knows, hybrids only together with TLS 1.2, a list of its own for the web port: settings for both ports
ODD = [[H, 'x25591'], ['X25519_MLKEM768', X], ['X25519_MLKEM768'], [H256], [H384], [H384, H]]
# What the OpenSSL client offers: its options, its groups in order, the key shares that it sends at once. In -groups a star marks a key share, without a star only the first group has one.
OFFERS = {'hybrid first': (['-tls1_3', '-groups', '*%s:*X25519' % H], [H, X], [H, X]),
          'x25519 first': (['-tls1_3', '-groups', '*X25519:*' + H], [X, H], [X, H]),
          'x25519 first, key share for it only': (['-tls1_3', '-groups', 'X25519:' + H], [X, H], [X]),
          'hybrid only': (['-tls1_3', '-groups', H], [H], [H]),
          'x25519 only': (['-tls1_3', '-groups', 'X25519'], [X], [X]),
          'secp256r1 only': (['-tls1_3', '-groups', 'P-256'], [P], [P]),
          'TLS 1.2 only': (['-tls1_2'], None, None)}
SHORT = ['hybrid only', 'x25519 only', 'TLS 1.2 only']
# The Java client and the admin client of the same commit: kind, engine, groups. Empty keeps the default.
OWN = [(kind, engine, groups) for kind in ('client', 'admin') for engine in ('default', 'JDK', 'Conscrypt') for groups in ([], [X, H], [X])]


def known(engine, java, names):
    """The names of the list that an engine can use."""
    hybrids = {'OpenSSL': [H], 'Conscrypt': [H], 'JDK': [H, H256, H384] if java > 21 else []}[engine]
    return [n for n in names or [H, X, P] if n in hybrids + [X, P]]


def rule(engine, allowed, groups, shares):
    """The group that a server should take. allowed: its list, in its order. groups and shares: what the client offers, in its order."""
    if groups is None: return 'TLS 1.2 x25519' if X in allowed else 'refused'
    if engine == 'JDK': return next((g for g in shares + groups if g in allowed), 'refused')  # the order of the client
    return next((g for g in allowed if g in groups), 'refused')  # the order of the server
