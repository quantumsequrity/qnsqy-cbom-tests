"""The listeners, the offers, and the rule that every measured result is compared with."""
H, X, P = 'X25519MLKEM768', 'x25519', 'secp256r1'
# name of the listener: its ssl.named.groups (empty: not set), only TLS 1.3?
LISTENERS = {'unset': ([], False), 'hybrid': ([H], True), 'hybridand12': ([H], False), 'hybridfirst': ([H, X], False), 'classicalfirst': ([X, H], False), 'classical': ([X, P], False),
             'wrongclassical': ([H, 'x25591'], False), 'wronghybrid': (['X25519_MLKEM768', X], False), 'wrong': (['X25519_MLKEM768'], False)}
# What the OpenSSL client offers: its options, its groups in order, the key shares that it sends at once. In -groups a star marks a key share, without a star only the first group has one.
OFFERS = {'hybrid first': (['-tls1_3', '-groups', '*%s:*X25519' % H], [H, X], [H, X]),
          'x25519 first': (['-tls1_3', '-groups', '*X25519:*' + H], [X, H], [X, H]),
          'x25519 first, key share for it only': (['-tls1_3', '-groups', 'X25519:' + H], [X, H], [X]),
          'hybrid only': (['-tls1_3', '-groups', H], [H], [H]),
          'x25519 only': (['-tls1_3', '-groups', 'X25519'], [X], [X]),
          'secp256r1 only': (['-tls1_3', '-groups', 'P-256'], [P], [P]),
          'TLS 1.2 only': (['-tls1_2'], None, None)}
# The Java client of the same commit: its ssl.provider and its ssl.named.groups
OWN = [(provider, groups) for provider in ('JDK', 'Conscrypt') for groups in ([], [H, X], [X, H], [X])]


def known(provider, java, names):
    """The names of the list that a provider can use. Others are ignored without an error."""
    return [n for n in names or [H, X, P] if n in [X, P] or n == H and (provider == 'Conscrypt' or java > 21)]


def rule(provider, allowed, groups, shares, only13=False):
    """The group that a broker should take. allowed: its list, in its order. groups and shares: what the client offers, in its order."""
    if groups is None:  # TLS 1.2 has no hybrid. Without a classical group it still has a key exchange that needs none, except Conscrypt with no usable name at all.
        if only13 or provider == 'Conscrypt' and not allowed: return 'refused'
        return 'TLS 1.2 x25519' if X in allowed else {'JDK': 'TLS 1.2 DH', 'Conscrypt': 'TLS 1.2 without a group'}[provider]
    if provider == 'JDK': return next((g for g in shares + groups if g in allowed), 'refused')  # the order of the client
    return next((g for g in allowed if g in groups), 'refused')  # the order of the broker
