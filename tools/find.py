#!/usr/bin/env python3
"""Which groups and curves do open-source programs write into their own code and settings?

    find.py projects.tsv          groups of a key exchange, and curves for new keys
    find.py projects.tsv cfrg     constructions that the CFRG has specified on top of such a group

Reads projects.tsv (key, repository, commit, version), takes the source of each project at that commit from
GitHub, and writes every place that names one of them, with six lines before and after it, to found.jsonl. It decides nothing: which of the places are a fixed choice, an option or
a test is for the reader to say. Nothing is stored and no code of a project is run.
"""
import concurrent.futures as cf, collections, json, re, sys, tarfile, time, urllib.request

EXT = {'go', 'rs', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'hh', 'java', 'kt', 'kts', 'scala', 'groovy', 'py', 'pyi', 'js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'rb', 'php',
       'cs', 'swift', 'm', 'mm', 'ex', 'exs', 'erl', 'hrl', 'pl', 'pm', 'lua', 'sh', 'bash', 'dart', 'zig', 'conf', 'cnf', 'cfg', 'ini', 'toml', 'yaml', 'yml', 'json', 'properties',
       'xml', 'tpl', 'tmpl', 'j2', 'template', 'in', 'schema', 'proto', 'mod', 'cmake', 'nix', 'env', 'config', 'cue', 'service', 'inc', 'ldif', 'sql'}
NAMES = {'dockerfile', 'makefile', 'openssl.cnf', 'sshd_config', 'ssh_config'}
TEST = re.compile(r'(^|/)(tests?|testing|testdata|test-data|testutils?|test_util|__tests__|__mocks__|spec|specs|e2e|examples?|samples?|docs?|documentation|fixtures?|mocks?|bench|benches|benchmarks?|'
                  r'integration|integration-tests?|functional|hack|fuzz|fuzzing|demo|demos|qa|playground|tests?-[^/]*|[^/]*-tests?|[^/]*_tests?|src/test|androidTest|jmh|internalClusterTest)(/|$)'
                  r'|_test\.(go|py|rs|exs|cc|cpp)$|(^|/)test_[^/]*$|\.(spec|test)\.[a-z]+$|Tests?\.(java|kt|scala|cs|groovy)$|IT\.java$|_SUITE\.erl$|(^|/)conftest\.py$', re.I)
VENDOR = re.compile(r'(^|/)(vendor|vendored|node_modules|third_party|third-party|thirdparty|3rdparty|3rd-party|external|extern|deps|submodules|bower_components|contrib/(openssl|boringssl|aws-lc))(/|$)|\.min\.js$', re.I)
KINDS = {
    # who sets the groups of TLS, or offers a setting for them
    'tls-groups': re.compile(r'CurvePreferences|curve_?preferences|curve-preferences|set1?_groups(_list)?\b|set1_curves(_list)?\b|set_ecdh_auto|set_tmp_ecdh|ssl_ecdh_curve|ssl_groups|ssl_ecdh|tls_?groups|tls-groups|'
                             r'ecdh_?curves?\b|ecdh-curves?\b|ecdhe?_curve|SSLOpenSSLConfCmd|bind-default-curves|server-default-curves|namedGroups|NamedGroup|SSL_CONF_cmd|kx_groups?\b|kx_group::|supported_groups|'
                             r'OpenSslContextOption\.GROUPS|TLS_?CURVES|tls_curves|tls-curves|elliptic_curves|ecCurves?\b|allowed_curves|CURVE_LIST|curves_list|keyExchangeGroups|key_exchange_groups|KeyShareEntr|CurveID\b', re.I),
    # the same through other libraries, and lists in configuration files of OpenSSL, GnuTLS, NSS, mbed TLS, wolfSSL, Erlang, Java and .NET
    'tls-more': re.compile(r'(?i:^\s*(?:groups|curves|tls-?groups|ssl_?groups|ecdh-?curve)\s*[=:]\s*["\']?[A-Za-z0-9:_*?/.+-]*(?:x25519|x448|p-?256|p-?384|p-?521|prime256v1|secp|mlkem))|mbedtls_ssl_conf_(?:curves|groups)|wolfSSL_\w*(?:UseSupportedCurve|set1?_groups|UseKeyShare)|'
                           r'GROUP-(?:X25519|SECP|X448|ALL)|SSL_NamedGroup\w*Set|\beccs\b|s2n_\w*(?:ecc_preferences|security_policy|cipher_preferences)|setNamedGroups|TlsCurves|SslCurves|EcdhCurves|setEcdhCurves|'
                           r'set_ecdh_curve|ecdhCurve|enableNamedGroups|\bnamed_groups\b|curve_?list\b|CURVE_?PREFERENCES|crypto-policies|SECLEVEL|set_ciphersuites|SSLPolicy|ssl_policy'),
    # settings of the Go runtime that change its TLS defaults
    'go-debug': re.compile(r'//go:debug\s|\bGODEBUG\b|\btls(?:mlkem|secpmlkem|demote256ecc|kyber)\b'),
    'hybrid': re.compile(r'X25519_?ML_?KEM_?768|MLKEM768_?X25519|X25519_?KYBER_?768|SecP256r1_?ML_?KEM_?768|SecP384r1_?ML_?KEM_?1024|mlkem768x25519|mlkem768nistp256|mlkem1024nistp384|sntrup761|0x11[eE][cCbBdD]\b|\b4588\b|tlsmlkem|tlskyber|prefer-post-quantum', re.I),
    'ssh-kex': re.compile(r'KexAlgorithms|KeyExchanges\b|kex_algorithms|KEX_ALGS|curve25519-sha256|ecdh-sha2-nistp|diffie-hellman-group', re.I),
    # who makes a key on a curve
    'new-key': re.compile(r'elliptic\.P(224|256|384|521)\(\)|ecdsa\.GenerateKey\(|ecdh\.(P256|P384|P521|X25519)\(\)|EC_KEY_new_by_curve_name|EVP_PKEY_CTX_set_ec_paramgen_curve_nid|EVP_EC_gen|EC_GROUP_new_by_curve_name|'
                          r'ECGenParameterSpec|ec\.generate_private_key|SECP(256|384|521)R1\(|namedCurve|createECDH|from_curve_name|PKCS_ECDSA_P\d+|ECDSA_P\d+_SHA|SigningKey::random|EcGroup|EllipticCurve\.|OpenSSL::PKey::EC|'
                          r'ecparam\s|ec_paramgen_curve|-newkey\s+ec|ssh-keygen\s|curve_name|generate_key_pair|EC\.generate|public_key:generate_key|KeyType\w*(EC|Ec)\w*|EC(DSA)?P?(256|384|521)\b', 0),
    'p256-name': re.compile(r'\b(prime256v1|secp256r1|nistp256|nistP256|P-256|P_256|P256|NIST_?P-?256|X9_62_prime256v1|X9_62_PRIME256V1|SECP256R1|secp256R1|CurveP256|CURVE_P256|NID_X9_62_prime256v1|ES256|ec256|EC256|ecdsap256|EcdsaP256)\b'),
}
CFRG = {
    'hpke': re.compile(r'\bhpke\b|hpke[-_.]|[-_./]hpke|\bHPKE', re.I),
    'vrf': re.compile(r'\bec_?vrf|\bvrf\b|verifiable random function', re.I),
    'frost': re.compile(r'\bFROST\b|\bfrost[-_](?:core|ed25519|ed448|p256|p384|ristretto255|secp256k1|dalek)|flexible round-optimi', 0),
    'opaque': re.compile(r'\bopaque[-_](?:ke|ts|wasm|server|client|js)\b|\bOPAQUE\b|serenity-kit/opaque|\baPAKE\b', 0),
    'oprf': re.compile(r'\bv?oprf\b|[-_./]v?oprf|oblivious pseudo-?random', re.I),
    'spake2': re.compile(r'spake2', re.I),
    'cpace': re.compile(r'\bcpace\b', re.I),
    'bls': re.compile(r'bls12[-_]?381|\bblst\b|\bbls[-_]?(?:sig|signature)', re.I),
    'bbs': re.compile(r'\bbbs\+|\bbbs[-_]?(?:sig|signature|2023)|\bBBS\b', 0),
    'sigma-proofs': re.compile(r'sigma[-_ ]?(?:proof|protocol)|\bfiat[-_ ]shamir\b|\blongfellow\b|\bzero[-_ ]knowledge proof', re.I),
    'hash-to-curve': re.compile(r'hash[-_ ]?to[-_ ]?(?:curve|group|field)\b|_XMD:SHA|SSWU', re.I),
    'ristretto-decaf': re.compile(r'ristretto(?:255)?\b|decaf448', re.I),
    'blind-rsa': re.compile(r'blind[-_ ]?rsa|\bRSABSSA|rsa[-_ ]blind[-_ ]sig', re.I),
    'vdaf': re.compile(r'\bvdaf\b|\bprio3\b|\bpoplar1\b', re.I),
}
if len(sys.argv) > 2 and sys.argv[2] == 'cfrg':
    KINDS = CFRG; EXT |= {'lock', 'sum', 'txt', 'gradle', 'csproj', 'pom'}
NEAR = 6


def stream(url):
    last = None
    for n in range(4):
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'curve-survey'}), timeout=120)
        except Exception as e:  # a slow answer: once more
            last = e; time.sleep(3 * (n + 1))
    raise last


def one(row):
    key, repo, commit, version = row
    out, files, langs, gomod, seen_bytes = [], 0, collections.Counter(), [], 0
    for attempt in range(3):
        try:
            out.clear(); files = 0; langs.clear(); gomod.clear()
            with stream(f'https://codeload.github.com/{repo}/tar.gz/{commit}') as r, tarfile.open(fileobj=r, mode='r|gz') as t:
                for m in t:
                    if not m.isfile() or m.size > 4_000_000: continue
                    path = m.name.split('/', 1)[1] if '/' in m.name else m.name
                    base = path.rsplit('/', 1)[-1].lower(); ext = base.rsplit('.', 1)[-1] if '.' in base else ''
                    if ext not in EXT and base not in NAMES and not base.startswith(('dockerfile', 'makefile')): continue
                    cls = 'vendor' if VENDOR.search(path) else 'test' if TEST.search(path) else 'own'
                    if cls == 'vendor': continue
                    text = t.extractfile(m).read().decode('utf-8', 'replace'); files += 1
                    if cls == 'own': langs[ext] += 1
                    if base == 'go.mod' and cls == 'own':
                        gomod.append({'path': path, 'go': re.findall(r'(?m)^go\s+(\S+)', text), 'toolchain': re.findall(r'(?m)^toolchain\s+(\S+)', text), 'godebug': re.findall(r'(?m)^\s*(?:godebug\s+)?(tls\w+=\d|default=go[\d.]+)', text)})
                    if not any(k.search(text) for k in KINDS.values()): continue
                    lines = text.split('\n')
                    for i, line in enumerate(lines):
                        if len(line) > 2000: continue
                        kinds = [k for k, x in KINDS.items() if x.search(line)]
                        if not kinds: continue
                        near = '' if cls != 'own' or kinds == ['p256-name'] else '\n'.join(s[:220] for s in lines[max(0, i - NEAR):i + NEAR + 1])
                        out.append({'key': key, 'class': cls, 'path': path, 'line': i + 1, 'kinds': kinds, 'text': line.strip()[:260], 'near': near})
            return {'key': key, 'repo': repo, 'commit': commit, 'version': version, 'files': files, 'languages': langs.most_common(6), 'gomod': gomod, 'ok': True}, out
        except Exception as e:
            err = f'{type(e).__name__}: {e}'; time.sleep(5)
    return {'key': key, 'repo': repo, 'commit': commit, 'version': version, 'ok': False, 'error': err}, []


def main():
    rows = [l.rstrip('\n').split('\t') for l in open(sys.argv[1], encoding='utf-8') if l.strip()]
    heads, places = [], 0
    with cf.ProcessPoolExecutor(4) as pool, open('found.jsonl', 'w', encoding='utf-8') as f:
        for head, found in pool.map(one, rows):
            heads.append(head); places += len(found)
            for x in found: f.write(json.dumps(x, ensure_ascii=False) + '\n')
            print(('ok   ' if head['ok'] else 'FAIL ') + head['key'], head.get('files'), len(found), head.get('error', ''), flush=True)
    json.dump(heads, open('projects.json', 'w'), indent=1)
    good = sum(h['ok'] for h in heads); print(f'{good} of {len(rows)} projects read, {places} places')
    sys.exit(0 if good == len(rows) else 1)


if __name__ == '__main__': main()
