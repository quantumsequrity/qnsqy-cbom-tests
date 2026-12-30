"""make.py: which packages of nixpkgs carry a copy of a cryptographic library of their own?

  python3 make.py names INDEX...        1. file names: reads prebuilt databases of nix-index, writes names.jsonl
  python3 make.py today [ATTRS.txt]     2. looks each of them (and each attribute in ATTRS.txt) up in the channel as it is today, writes today.jsonl
  python3 make.py rust                  2b. lists every program that is built with cargo, writes rust.txt (for: load work/rust.txt)
  python3 make.py load [LIST]           3. loads the packages and looks into their files, writes content.jsonl
  python3 make.py table                 4. writes data.json, data.csv and the tables of the page

INDEX: https://github.com/nix-community/nix-index-database/releases (index-x86_64-linux), about 100 MB.
Needs Python 3.12 or newer, curl, zstd and brotli. Step 3 also takes the scanner qnsqy-cbom when CBOM=/path/to/qnsqy-cbom is set.
Only reads: nothing of a package is installed or run. All files land in the folder WORK (default ./work)."""
import collections, csv, glob, hashlib, io, json, mmap, multiprocessing, os, re, shutil, struct, subprocess, sys, tarfile, zipfile, zlib

WORK = os.environ.get('WORK', 'work'); CHANNEL = os.environ.get('CHANNEL', 'nixos-unstable'); CACHE = os.environ.get('CACHE', 'https://cache.nixos.org/')
CBOM = os.environ.get('CBOM', '')
def at(*p): return os.path.join(WORK, *p)

# ---------------------------------------------------------------- 1. names
END = r'(?:\.so(?:\.[0-9A-Za-z_]+)*|(?:\.[0-9.]+)?\.dylib|\.a|\.lib|\.dll)$'
MID = r'(?:[-_.][0-9A-Za-z_.+-]*?)?'
NAMES = [(a, re.compile(p)) for a, p in [
    ('OpenSSL', r'(?:lib|cyg|msys-)(?:crypto|ssl)' + MID + END), ('OpenSSL', r'(?:lib|ss)leay(?:32|64)?[a-zA-Z]*' + MID + END), ('LibreSSL', r'libtls' + MID + END),
    ('BoringSSL', r'lib(?:boring(?:ssl|crypto)|mono-btls|.*tcnative.*|.*conscrypt.*)' + MID + END),
    ('BoringSSL', r'(?:netty-tcnative-boringssl-static|netty-tcnative-fips-boringssl-static|conscrypt|grpc-netty-shaded|netty-(?:incubator-)?codec-(?:native-)?quic)[^/]*\.jar$'),
    ('AWS-LC', r'(?:lib)?(?:aws[-_]?lc|amazonCorrettoCryptoProvider)[^/]*?' + END), ('AWS-LC', r'(?i:amazoncorrettocryptoprovider|amazon-corretto-crypto-provider|aws-crt-[0-9])[^/]*\.jar$'),
    ('mbedTLS', r'(?:lib)?(?:mbedtls|mbedcrypto|mbedx509|tfpsacrypto|polarssl)' + MID + END), ('wolfSSL', r'(?:lib)?(?:wolfssl|cyassl|wolfcrypt)' + MID + END),
    ('libsodium', r'(?:lib)?sodium' + MID + END), ('GnuTLS', r'(?:lib)?gnutls' + MID + END), ('nettle', r'(?:lib)?(?:nettle|hogweed)' + MID + END), ('Libgcrypt', r'(?:lib)?gcrypt' + MID + END),
    ('NSS', r'(?:lib)?(?:nss3|softokn3|freebl3|freeblpriv3)' + MID + END), ('Botan', r'(?:lib)?botan' + MID + END), ('Crypto++', r'(?:lib)?(?:cryptopp|crypto\+\+)' + MID + END),
    ('LibTomCrypt', r'(?:lib)?tomcrypt' + MID + END), ('BearSSL', r'(?:lib)?bearssl' + MID + END), ('s2n-tls', r'(?:lib)?s2n' + MID + END), ('liboqs', r'(?:lib)?oqs' + MID + END),
    ('leancrypto', r'(?:lib)?leancrypto' + MID + END), ('libssh', r'(?:lib)?ssh' + MID + END), ('libssh2', r'(?:lib)?ssh2' + MID + END),
    # programs and engines that are known to hold a library inside
    ('in: Flutter', r'libflutter_linux_gtk\.so$'), ('in: Electron or Chromium', r'chrome_100_percent\.pak$|libcef\.so$'), ('in: NW.js', r'nw_100_percent\.pak$')]]
FAST = re.compile(rb'(?i)crypt|ssl|eay|tls|mbed|psa|poly|aws|tcnative|correct|cyass|sodium|nettle|hogweed|nss|softokn|freebl|botan|s2n|oqs|ssh|btls|quic|grpc-netty|flutter_linux|_100_percent|libcef')
# packages that are the library itself, also as a build of their own inside of another package; and files that only have a library's name
ITSELF = re.compile(r'^(openssl|libressl|boringssl|aws-lc|mbedtls|gnutls|nettle|libgcrypt|nss|libsodium|botan|crypto\+\+|libtomcrypt|bearssl|s2n-tls|liboqs|libssh2?|libretls|leancrypto|rustls-libssl)(-static)?(-[a-z0-9_]+-unknown-linux-\w+)?-\d')
BINDING = re.compile(r'(_plugin|_stubs|-vala|_iostream_openssl|_client|_server)\.(so|a)|\.so\.txt$|/lib/php/extensions/|/lib/ipsec/|/libtcnative-2\.so|/libbotan\.so$|/myr/')
def family(path):
    n = path.rsplit('/', 1)[-1]
    for a, p in NAMES:
        if p.match(n): return None if BINDING.search(path) else a
def packages(index):
    """(package, [(meta, path)]) of a nix-index database, format version 1. meta ends in r file, x program, d folder, s link"""
    f = open(index, 'rb', buffering=0); assert f.read(12) == b'NIXI' + struct.pack('<Q', 1), 'another format'
    z = subprocess.Popen(['zstd', '-dc'], stdin=f, stdout=subprocess.PIPE); f.close()
    buf, i, prev, shared, entries = b'', 0, b'', 0, []
    while True:
        more = z.stdout.read(1 << 22); buf = buf[i:] + more; i = 0; last = len(buf)
        while True:
            n = buf.find(b'\0', i)
            if n < 0 or n + 4 >= last and more: break
            d = buf[n + 1]; j = n + 2
            if d == 128: d = struct.unpack('>h', buf[n + 2:n + 4])[0]; j = n + 4
            elif d > 127: d -= 256
            e = buf.find(b'\n', j)
            if e < 0: break
            meta = buf[i:n]; shared += d; prev = prev[:shared] + buf[j:e]; i = e + 1
            if meta == b'p': yield json.loads(prev), entries; prev, shared, entries = b'', 0, []
            else: entries.append((meta, prev))
        if not more: assert i == last and not entries and z.wait() == 0, 'the index is not complete'; return
def names(*indexes):
    n = k = 0; seen = set()
    with open(at('names.jsonl'), 'w') as out:
        for index in indexes:
            for p, files in packages(index):
                n += 1; hits = []
                if p['hash'] in seen or ITSELF.match(p['name']): continue
                for meta, path in files:
                    if meta[-1:] in b'rx' and int(meta[:-1]) >= 4096 and FAST.search(path, path.rfind(b'/') + 1):
                        a = family(path.decode(errors='replace'))
                        if a: hits.append([a, int(meta[:-1]), path.decode(errors='replace')])
                if hits:
                    o = p['origin']; k += 1; seen.add(p['hash']); out.write(json.dumps({'attr': o['attr'], 'top': o['toplevel'], 'name': p['name'], 'hash': p['hash'], 'files': hits}) + '\n')
    print(n, 'store paths read,', k, 'with a file that has the name of a library')

# ---------------------------------------------------------------- 2. today
def unpack(b):
    if b[:1] in (b'{', b'S', b''): return b
    if b[:4] == b'\x28\xb5\x2f\xfd':
        try: from compression import zstd; return zstd.decompress(b)  # Python 3.14 and newer
        except ImportError: tool = 'zstd'
    else: tool = 'xz' if b[:1] == b'\xfd' else 'brotli'
    return subprocess.run([tool, '-dc'], input=b, capture_output=True, check=True).stdout
def fetch(files, jobs=12):
    """Small files of cache.nixos.org into WORK/cache, side by side. A file that does not exist there is kept empty."""
    os.makedirs(at('cache'), exist_ok=True); need = [f for f in dict.fromkeys(files) if not os.path.exists(at('cache', f))]
    for i in range(0, len(need), 2000):
        cfg = ''.join(f'url = "{CACHE}{f}"\noutput = "{at("cache", f)}.part"\n' for f in need[i:i + 2000])
        r = subprocess.run(['curl', '-4', '-sS', '--parallel', '--parallel-max', str(jobs), '--retry', '3', '-m', '600', '-w', '%{http_code} %{url}\n', '-K', '-'], input=cfg, capture_output=True, text=True)
        for l in r.stdout.splitlines():
            code, f = l.split(' ', 1)[0], l.rsplit('/', 1)[1]; p = at('cache', f)
            if code == '200': os.replace(p + '.part', p)
            elif code in ('403', '404'): open(p, 'wb').close()
            if os.path.exists(p + '.part'): os.remove(p + '.part')
def small(f):
    try: return unpack(open(at('cache', f), 'rb').read())
    except FileNotFoundError: return b''
def narinfo(h): return dict(l.split(': ', 1) for l in small(h + '.narinfo').decode().splitlines() if ': ' in l)
def refs(h): return [r for r in narinfo(h).get('References', '').split() if r[:32] != h]
def listing(h):
    """[(kind, size or target, path, offset in the NAR)] of a store path"""
    out, b = [], small(h + '.ls')
    def walk(t, p):
        if t['type'] == 'directory':
            for k, v in t['entries'].items(): walk(v, p + '/' + k)
        elif t['type'] == 'regular': out.append(('x' if t.get('executable') else 'r', t.get('size', 0), p, t.get('narOffset', 0)))
        else: out.append(('s', t['target'], p, 0))
    if b: walk(json.loads(b)['root'], '')
    return out
def channel():
    """commit, {name: [hash]}, {attribute: package} of the channel"""
    for f in ('git-revision', 'store-paths.xz', 'packages.json.br'):
        if not os.path.exists(at(CHANNEL + '.' + f)): subprocess.run(['curl', '-4', '-sSL', '--fail', '-m', '600', '-o', at(CHANNEL + '.' + f), f'https://channels.nixos.org/{CHANNEL}/{f}'], check=True)
    by = collections.defaultdict(list)
    for l in subprocess.run(['xz', '-dc', at(CHANNEL + '.store-paths.xz')], capture_output=True, text=True).stdout.split(): by[l[44:]].append(l[11:43])
    slim = at(CHANNEL + '.attrs.json')
    if not os.path.exists(slim):
        d = json.loads(subprocess.run(['brotli', '-dc', at(CHANNEL + '.packages.json.br')], capture_output=True).stdout)['packages']
        json.dump({a: {'name': v.get('name'), 'version': v.get('version'), 'file': (v['meta'].get('position') or '').rsplit(':', 1)[0], 'binary': 'binaryNativeCode' in [s.get('shortName') for s in v['meta'].get('sourceProvenance') or [] if isinstance(s, dict)],
                       'unfree': v['meta'].get('unfree')} for a, v in d.items()}, open(slim, 'w'))
    return open(at(CHANNEL + '.git-revision')).read().strip(), by, json.load(open(slim))
def architecture(by):
    """a function that says for which processor a store path is made: by the C library that it refers to, itself or over at most three others"""
    glibc = [h for n, v in by.items() if re.match(r'glibc-\d[\d.]*(-\d+)?$', n) for h in v]; fetch([h + '.ls' for h in glibc])
    x86 = {h for h in glibc if any(p.endswith('ld-linux-x86-64.so.2') for k, s, p, o in listing(h))}; other = set(glibc) - x86; known = {}
    def arch(h, depth=0):
        if (h, depth) not in known:
            r = {x[:32] for x in refs(h)}
            known[h, depth] = 'x86_64' if r & x86 else 'other' if r & other else next((a for x in sorted(r) if depth < 3 for a in [arch(x, depth + 1)] if a), None)
        return known[h, depth]
    return arch
OUTPUT = re.compile(r'^(-(lib|bin|dev|static|tools|unwrapped|steamcompattool))?$')
CODE = re.compile(r'(\.so(\.[0-9.]+)?|\.a|\.node|\.dylib|\.dll|\.jar|\.whl|\.nupkg)$')
def today(extra=None):
    commit, by, pk = channel(); asked = {l.strip() for l in open(extra) if l.strip()} if extra else set() 
    jobs = {h for v in by.values() for h in v}
    old = [json.loads(l) for l in open(at('names.jsonl'))] if os.path.exists(at('names.jsonl')) else []
    attrs = sorted({r['attr'] for r in old} | asked)
    arch = architecture(by)
    tops = {}
    for a in attrs:
        n = (pk.get(a) or {}).get('name'); tops[a] = [(h, m) for m in by if n and m.startswith(n) and OUTPUT.match(m[len(n):]) for h in by[m]]
    level = {h for v in tops.values() for h, n in v}; seen = set(level)
    for _ in range(4):  # what a package refers to and what is no job of its own: unpacked AppImages, own builds of a library
        fetch([h + '.narinfo' for h in level]); level = {r[:32] for h in level for r in refs(h) if r[:32] not in jobs} - seen; seen |= level
        if not level: break
    fetch([h + '.ls' for h in seen])
    with open(at('today.jsonl'), 'w') as out:
        for a, v in tops.items():
            if not v: out.write(json.dumps({'attr': a, 'gone': a not in pk}) + '\n')
            for h, n in v:
                if arch(h) == 'other': continue
                inner, stack = [], [r for r in refs(h) if r[:32] not in jobs]
                while stack:
                    r = stack.pop()
                    if r not in inner: inner.append(r); stack += [q for q in refs(r[:32]) if q[:32] not in jobs]
                for p in [h + '-' + n] + inner:
                    if ITSELF.match(p[33:]): continue
                    files = [(k, s, q) for k, s, q, o in listing(p[:32]) if k in 'rx' and s >= 4096]
                    hits = [[family(q), s, q] for k, s, q in files if family(q)]; code = any(k == 'x' and s >= 100_000 or CODE.search(q) for k, s, q in files) and (p[:32] == h or p[33:38].lower() == n[:5].lower() or re.search('unwrapped|extracted', p[33:]))
                    if hits or p[:32] == h or a in asked and code: out.write(json.dumps({'attr': a, 'name': n, 'store': p, 'inside': p[:32] != h, 'load': bool(hits or a in asked and code), 'files': hits}) + '\n')
    print(CHANNEL, commit, len(attrs), 'attributes,', sum(1 for v in tops.values() if not v), 'without a build in this channel')

def rust():
    """every program of the channel that nixpkgs builds with cargo, read from the package sources of the channel: writes rust.txt"""
    commit, by, pk = channel(); f = at(CHANNEL + '.nixexprs.tar.xz'); files = set()
    if not os.path.exists(f): subprocess.run(['curl', '-4', '-sSL', '--fail', '-m', '900', '-o', f, f'https://channels.nixos.org/{CHANNEL}/nixexprs.tar.xz'], check=True)
    with tarfile.open(f) as t:
        for m in t:
            if m.isfile() and m.name.endswith('.nix') and '/pkgs/' in m.name and re.search(rb'buildRustPackage|cargoSetupHook|fetchCargoVendor|importCargoLock|cargoHash', t.extractfile(m).read()): files.add(m.name.split('/', 1)[1])
    many = collections.Counter(v['file'] for v in pk.values()); names = {}  # a file with 20 and more packages is a generated list, not a Rust program
    for a, v in sorted(pk.items(), key=lambda x: (len(x[0]), x[0])):
        if v['file'] in files and many[v['file']] < 20 and v['name'] in by: names.setdefault(v['name'], a)
    fetch([h + '.narinfo' for n in names for h in by[n]]); fetch([r[:32] + '.narinfo' for n in names for h in by[n] for r in refs(h)]); arch = architecture(by)
    rows = [(h, n, a) for n, a in names.items() for h in by[n] if arch(h) != 'other']
    with open(at('rust.txt'), 'w') as out: out.writelines(f'{h}-{n} {a}\n' for h, n, a in rows)
    print(CHANNEL, commit, len(files), 'files,', len(names), 'packages with a build,', len(rows), 'store paths')

# ---------------------------------------------------------------- 3. content
# BODY: names of its own source files or messages, they stand in the compiled code of the library and not in a program that links to it
V = rb'(\d+\.\d+(?:\.\d+)*[a-z]{0,2}(?:-[a-z0-9]{1,8})?)'
BODY = {'BoringSSL': [rb'boringssl[~+\w.-]{0,24}/(?:src/)?(?:crypto|ssl|decrepit|gen)/[\w/.]+\.(?:cc|c|h|S|inc)', rb'\(compatible; BoringSSL\)', rb'\.\.[/\\]ssl[/\\]ssl_lib\.cc', rb'(?:boring|btls)-sys-[\d.]+/', rb'_goboringcrypto_(?:AES|SHA|EVP|RSA)_\w+'],
    'AWS-LC': [rb'aws-lc/(?:crypto|ssl)/', rb'aws-lc(?:-fips)?-sys-[\d.]+/', rb'compatible; AWS-LC', rb'AWS-LC FIPS'], 'ring': [rb'/ring-0\.\d+\.\d+/(?:src|crypto)/', rb'ring_core_0_\d+_\d+_'],
    'OpenSSL': [rb'crypto[/\\](?:evp[/\\]evp_enc|err[/\\]err_all|rand[/\\]rand_lib|evp[/\\]evp_fetch|bio[/\\]bss_file)\.c', rb'ssl[/\\]ssl_lib\.c', rb'ssl/statem/statem_clnt\.c', rb'\x00(?:s3_clnt|evp_enc)\.c\x00'], 'LibreSSL': [rb'LibreSSL \d+\.\d+\.\d+'],
    'mbedTLS': [rb'(?i:mbed ?TLS) \d+\.\d+\.\d+', rb'SSL - (?:The connection indicated an EOF|Processing of the ServerHello)', rb'X509 - Unavailable feature, e\.g\. RSA', rb'mbedtls[/\\]library[/\\]\w+\.c'],
    'wolfSSL': [rb'wolfSSL (?:Entering|Leaving|error)', rb'wolfcrypt[/\\]src[/\\]\w+\.c'], 'libsodium': [rb'libsodium[/\\](?:crypto_\w+|sodium)[/\\]'], 'GnuTLS': [rb'gnutls-\d+\.\d+\.\d+/lib/'], 'NSS': [rb'Version: NSS \d+\.\d+', rb'\$Header: NSS \d+'],
    'Libgcrypt': [rb'This is Libgcrypt \d+\.\d+'], 'Botan': [rb'Botan \d+\.\d+\.\d+ \('], 'LibTomCrypt': [rb'LibTomCrypt \d+\.\d+', rb'tomcrypt[/\\]src[/\\]\w+'], 'Crypto++': [rb'N8CryptoPP\d+(?:Rijndael|SHA256|RandomPool)', rb'CryptoPP: '], 's2n-tls': [rb's2n[/\\]tls[/\\]s2n_\w+\.c'],
    'libssh2': [rb'SSH-2\.0-libssh2_\d'], 'libssh': [rb'SSH-2\.0-libssh_\d']}
WORD = {'BoringSSL': rb'boringssl|BoringSSL|boring-sys|btls-sys|goboringcrypto|ssl_lib\.cc', 'AWS-LC': rb'aws-lc|AWS-LC', 'ring': rb'ring[-_](?:0|core)', 'OpenSSL': rb'(?:evp_enc|ssl_lib|statem_clnt|s3_clnt|err_all|rand_lib|bss_file|evp_fetch)\.c', 'LibreSSL': rb'LibreSSL',
    'mbedTLS': rb'mbedtls|bed TLS|bedTLS|SSL - |X509 - ', 'wolfSSL': rb'wolfSSL|wolfcrypt', 'libsodium': rb'libsodium', 'GnuTLS': rb'gnutls-', 'NSS': rb'NSS \d', 'Libgcrypt': rb'Libgcrypt', 'Botan': rb'Botan', 'LibTomCrypt': rb'LibTomCrypt|tomcrypt', 'Crypto++': rb'CryptoPP', 's2n-tls': rb's2n',
    'libssh2': rb'libssh2_', 'libssh': rb'libssh_'}
VERSION = {'OpenSSL': [rb'OpenSSL ' + V + rb'(?: |-fips ){1,2}(?:\[[^\]]*\] )?\d{1,2} [A-Z][a-z]{2} \d{4}'], 'LibreSSL': [rb'LibreSSL ' + V], 'AWS-LC': [rb'compatible; AWS-LC ' + V, rb'AWS-LC(?: FIPS)?[ -]' + V, rb'aws-lc(?:-fips)?-sys-' + V + rb'/'], 'BoringSSL': [rb'(?:boring|btls)-sys-' + V + rb'/'],
    'ring': [rb'/ring-' + V + rb'/'], 'mbedTLS': [rb'(?i:mbed ?TLS) ' + V, rb'mbedtls-' + V + rb'/'], 'NSS': [rb'Version: NSS ' + V, rb'\$Header: NSS ' + V], 'Libgcrypt': [rb'This is Libgcrypt ' + V], 'Botan': [rb'Botan ' + V], 'LibTomCrypt': [rb'LibTomCrypt ' + V],
    'libssh2': [rb'SSH-2\.0-libssh2_' + V], 'libssh': [rb'SSH-2\.0-libssh_' + V], 'wolfSSL': [rb'wolfssl-' + V + rb'[/\\-]'], 'GnuTLS': [rb'\x00(3\.\d+\.\d+)\x00'], 'libsodium': [rb'\x00(1\.0\.\d+)\x00'], 'liboqs': [rb'\x00(0\.\d+\.\d+)\x00']}
# functions that a file defines itself (symbol tables): for libraries without a text of their own
SYMBOL = {'libsodium': 'sodium_init', 'nettle': 'nettle_sha256_digest nettle_sha256_init nettle_rsa_pkcs1_verify', 'GnuTLS': 'gnutls_global_init', 'BearSSL': 'br_ssl_client_init_full', 'mbedTLS': 'mbedtls_ssl_init mbedtls_sha256_init mbedtls_sha256', 'wolfSSL': 'wolfSSL_new', 's2n-tls': 's2n_connection_new',
    'liboqs': 'OQS_KEM_new', 'libssh2': 'libssh2_session_init_ex', 'libssh': 'ssh_new', 'NSS': 'NSS_Init NSC_Initialize FREEBL_GetVector', 'Libgcrypt': 'gcry_check_version', 'LibTomCrypt': 'register_cipher', 'interface of OpenSSL': 'EVP_EncryptInit_ex SSL_CTX_new'}
SYMBOL = {n.encode(): k for k, v in SYMBOL.items() for n in v.split()}
BODY, WORD, VERSION = ({k: re.compile(b'|'.join(v)) for k, v in BODY.items()}, {k: re.compile(v) for k, v in WORD.items()}, {k: [re.compile(x) for x in v] for k, v in VERSION.items()})
CRATES = {'ring', 'rustls', 'aws-lc-rs', 'aws-lc-sys', 'aws-lc-fips-sys', 'openssl-src', 'openssl-sys', 'boring-sys', 'btls-sys', 'libsodium-sys', 'libsodium-sys-stable', 'mbedtls-sys-auto', 'wolfssl-sys', 'graviola'}
# the same crates by the paths of their source files, which stay in a Rust program: a second way, without the note of cargo-auditable
PATHS = re.compile(rb'/(' + b'|'.join(c.encode() for c in sorted(CRATES, key=len, reverse=True)) + rb')-(\d+\.\d+\.\d+(?:-[a-z]+\.\d+)?)(?:\+[\w.]+)?/(?:src|crypto|aws-lc)/')
SANDBOX = re.compile(rb'(?<![\w./-])/build/[\w.+-]+/[\w./+-]{3,80}')  # the folder in which Nix builds a package
RUST = re.compile(rb'(?:rustls|ring|aws-lc-rs|-sys|openssl-src|graviola)-\d')
def text(b): return re.sub(r'[^\x20-\x7e]+', ' ', b.decode('latin-1')).strip()[-110:]
def tables(d):
    """What the tables of an ELF file or an ar archive say: ({library: function that is defined here}, [libraries it links to], [crates that cargo-auditable noted], [compilers])"""
    own, need, crates, made = {}, [], [], []
    try:
        if d[:7] == b'!<arch>' and d[8:10] == b'/ ':
            t = bytes(d[68:68 + int(d[56:66])]); own = {SYMBOL[x]: x.decode() for x in t[4 + 4 * struct.unpack_from('>I', t)[0]:].split(b'\0') if x in SYMBOL}
        if d[:6] != b'\x7fELF\x02\x01': return own, need, crates, made  # only 64 bit, little endian
        o = struct.unpack_from('<Q', d, 40)[0]; size, n, names_at = struct.unpack_from('<HHH', d, 58); S = [struct.unpack_from('<IIQQQQIIQQ', d, o + i * size) for i in range(n)]
        for s in S:
            body, st = lambda: bytes(d[s[4]:s[4] + s[5]]), S[s[6]] if s[6] < n else None
            if s[1] in (2, 11):
                t = bytes(d[st[4]:st[4] + st[5]]); want = {i + 1: x for x in SYMBOL for i in [t.find(b'\0' + x + b'\0')] if i >= 0}
                if want: own.update({SYMBOL[want[a]]: want[a].decode() for a, b, c, where, e, f in struct.iter_unpack('<IBBHQQ', body()) if where and a in want})
            elif s[1] == 6:
                for tag, v in struct.iter_unpack('<qQ', body()):
                    if tag == 1: need.append(bytes(d[st[4] + v:st[4] + v + 200]).split(b'\0')[0].decode())
            elif bytes(d[S[names_at][4] + s[0]:S[names_at][4] + s[0] + 9]) == b'.comment\0': made = sorted({text(x)[:80] for x in body().split(b'\0') if x})[:6]
            elif bytes(d[S[names_at][4] + s[0]:S[names_at][4] + s[0] + 8]) == b'.dep-v0\0':
                crates = [f"{p['name']} {p['version']}" for p in json.loads(zlib.decompress(body()))['packages'] if p['name'] in CRATES and p.get('kind') != 'build']
    except (struct.error, IndexError, ValueError, KeyError, TypeError, OverflowError, MemoryError, zlib.error): pass  # a damaged or unusual table: the texts of the file still count
    return own, [x for x in need if re.search(r'crypto|ssl|tls|sodium|nettle|hogweed|gcrypt|nss3|botan|ssh', x)], crates, made
def look(d):
    """({library: [version, proof]}, links, crates by the note of cargo-auditable, crates by their source paths, [compilers, a source path of the build]) for the bytes of one compiled file"""
    out = {}
    for lib, w in WORD.items():
        if not w.search(d): continue
        for m in BODY[lib].finditer(d):
            a, b = m.start(), m.end()
            while a > 0 and 31 < d[a - 1] < 127 and m.start() - a < 90: a -= 1
            while b < len(d) and 31 < d[b] < 127 and b - m.end() < 40: b += 1
            t = bytes(d[a:b])
            if lib == 'OpenSSL' and re.search(rb'boringssl|aws-lc|fipsmodule|\.cc|libressl', t): continue
            out[lib] = ['', text(t)]; break
    if 'AWS-LC' in out and 'oring' not in out.get('BoringSSL', ['', 'oring'])[1]: del out['BoringSSL']  # the two share this file name
    own, need, crates, made = tables(d)
    for lib, f in own.items():
        if lib != 'interface of OpenSSL' or not set(out) & {'OpenSSL', 'BoringSSL', 'AWS-LC', 'LibreSSL'}: out.setdefault(lib, ['', 'defines ' + f])
    for lib in out:
        for p in VERSION.get(lib, []):
            v = sorted({re.sub('-unknown$', '', x[1].decode()) for x in p.finditer(d)})
            if v and (len(v) == 1 or not p.pattern.startswith(rb'\x00')): out[lib][0] = ('crate ' if b'-sys-' in p.pattern else '') + ' + '.join(v[:3]); break
    paths = sorted({f'{x[1].decode()} {x[2].decode()}' for x in PATHS.finditer(d)}) if RUST.search(d) else []
    m = re.search(rb'Chrome/(\d+\.\d+\.\d+\.\d+)[^\x00]{0,20}Electron/([\w.+-]+)|Electron/(\d+\.\d+\.\d+)', d) if 'BoringSSL' in out else None
    if m: out['BoringSSL'][0] = 'in Electron ' + (m[2] or m[3]).decode()
    elif 'BoringSSL' in out and not out['BoringSSL'][0]:
        m = re.search(rb'Chrome/(\d{2,3}\.\d+\.\d{4}\.\d+)', d); out['BoringSSL'][0] = 'in Chromium ' + m[1].decode() if m else ''
    m = SANDBOX.search(d) if out else None
    return out, need, crates, paths, [made, text(m[0]) if m else '']
CPU = {3: 'i386', 8: 'mips', 20: 'ppc', 21: 'ppc64', 22: 's390x', 40: 'arm', 62: 'x86_64', 183: 'arm64', 243: 'riscv64', 258: 'loongarch64'}
def system(d):
    """for which system a compiled file is made"""
    if d[:2] == b'MZ': return 'windows'
    if d[:4] in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xce\xfa\xed\xfe'): return 'macos or ios'
    if d[:7] == b'!<arch>':
        i = d.find(b'\x7fELF', 0, 1 << 24); return system(d[i:i + 4096]) if i > 0 else 'macos or ios' if d.find(b'\xcf\xfa\xed\xfe', 0, 1 << 24) > 0 else 'windows' if d.find(b'.drectve', 0, 1 << 24) > 0 or d.find(b'.obj/', 0, 1 << 24) > 0 else 'unknown'
    if d[:4] != b'\x7fELF': return 'unknown'
    kind = 'android' if d.find(b'\0Android\0', 0, 1 << 16) > 0 else 'linux'
    return kind + ' ' + CPU.get(struct.unpack_from('<H' if d[5] == 1 else '>H', d, 18)[0], 'other')
def compiled(b): return b[:4] in (b'\x7fELF', b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xce\xfa\xed\xfe') or b[:2] == b'MZ' or b[:7] == b'!<arch>'
ZIP = ('.jar', '.zip', '.whl', '.war', '.ear', '.nupkg', '.vsix')
def archive(f, name, depth=0):
    """compiled files in a zip archive, and in the archives inside of it"""
    try:
        with zipfile.ZipFile(f) as z:
            for i in z.infolist():
                if not 4096 <= i.file_size <= 400_000_000 or i.filename.endswith(('.class', '.html', '.js', '.txt', '.xml', '.py')): continue
                with z.open(i) as g: first = g.read(8)
                if compiled(first): yield f'{name}!/{i.filename}', z.read(i)
                elif first[:4] == b'PK\3\4' and i.filename.endswith(ZIP) and depth < 2: yield from archive(io.BytesIO(z.read(i)), f'{name}!/{i.filename}', depth + 1)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, zlib.error): pass
def inspect(root):
    """[path, size, start of its SHA-256, system, libraries, links, crates noted, crates by path, [compilers, a source path of the build]] for each compiled file with a library or with crates of cryptography inside"""
    def one(q, d):
        libs, need, crates, paths, marks = look(d)
        if libs or crates or paths: yield [q, len(d), hashlib.sha256(d).hexdigest()[:16], system(d), libs, need, crates, paths, marks]
    for base, _, files in os.walk(root):
        for f in sorted(files):
            p = os.path.join(base, f); q = '/' + os.path.relpath(p, root)
            with open(p, 'rb') as h:
                if compiled(h.read(8)):
                    with mmap.mmap(h.fileno(), 0, access=mmap.ACCESS_READ) as d: yield from one(q, d)
                elif f.endswith(ZIP):
                    for q, d in archive(p, q): yield from one(q, d)
def nar(f, dest):
    """Unpacks a NAR stream: only compiled files and archives of 4 KB or more are written. Gives the sum of the whole stream"""
    h = hashlib.sha256()
    def read(n):
        b = f.read(n); h.update(b); assert len(b) == n, 'the stream ended too early'; return b
    def word():
        n = struct.unpack('<Q', read(8))[0]; assert n < 5000; return read(n + -n % 8)[:n]
    def content(path):
        n = struct.unpack('<Q', read(8))[0]; first = read(min(n, 1 << 20)); keep = n >= 4096 and (compiled(first) or path.endswith(ZIP) and first[:2] == b'PK'); left = n - len(first)
        if keep: os.makedirs(os.path.dirname(path), exist_ok=True); o = open(path, 'wb'); o.write(first)
        while left: b = read(min(left, 1 << 20)); left -= len(b); keep and o.write(b)
        if keep: o.close()
        read(-n % 8)
    def node(path):
        assert word() == b'('; assert word() == b'type'; t = word()
        if t == b'regular':
            w = word()
            if w == b'executable': word(); w = word()
            if w == b'contents': content(path); w = word()
            assert w == b')'
        elif t == b'symlink': word(); word(); assert word() == b')'
        else:
            while word() == b'entry':
                assert word() == b'('; word(); name = word().decode(errors='replace'); assert name not in ('', '.', '..') and '/' not in name; word(); node(os.path.join(path, name)); assert word() == b')'
    assert word() == b'nix-archive-1'; node(dest); return h.digest()
def nix32(b):
    n = int.from_bytes(b, 'little'); return ''.join('0123456789abcdfghijklmnpqrsvwxyz'[n >> 5 * i & 31] for i in range(51, -1, -1))
def scan(dest, r):
    """what the scanner says about the same files: [[name, version, files]]. When it fails, only this second answer is missing"""
    o = dest + '.cbom.json'; found = []
    try:
        subprocess.run([CBOM, 'scan', dest, '-q', '--no-code', '--max-file-size', '700000000', '--max-seconds', '300', '--force', '-o', o], capture_output=True, timeout=600)
        with open(o) as f: d = json.load(f)
        for c in d.get('components', []):
            if c['type'] == 'library': found.append([c['name'], c.get('version') or '', sorted({q.get('location', '') for q in c.get('evidence', {}).get('occurrences', [])})[:200]])
    except Exception as e: r['scanner_error'] = f'{type(e).__name__}: {e}'[:200]
    if os.path.exists(o): os.remove(o)
    return found
def load_one(store):
    h, dest = store[:32], at('unpacked', store[:32]); r = {'store': store, 'files': [], 'scanner': []}
    try:
        i = dict(l.split(': ', 1) for l in subprocess.run(['curl', '-4', '-sS', '--fail', '--retry', '3', '-m', '60', CACHE + h + '.narinfo'], capture_output=True, text=True, check=True).stdout.splitlines() if ': ' in l)
        r['store'] = i['StorePath'][11:]; z = {'xz': ['xz', '-dc'], 'none': ['cat'], 'bzip2': ['bzip2', '-dc']}.get(i['Compression'], ['zstd', '-dcq'])
        c = subprocess.Popen(['curl', '-4', '-sS', '--fail', '--retry', '3', '-m', '1500', CACHE + i['URL']], stdout=subprocess.PIPE); u = subprocess.Popen(z, stdin=c.stdout, stdout=subprocess.PIPE); c.stdout.close()
        os.makedirs(dest, exist_ok=True); s = nar(u.stdout, dest); u.wait(); c.wait()
        if i['NarHash'] != 'sha256:' + nix32(s): raise ValueError('the sum does not fit')
        r['files'] = list(inspect(dest))
        if CBOM and any(os.scandir(dest)): r['scanner'] = scan(dest, r)
    except Exception as e: r['error'] = f'{type(e).__name__}: {e}'[:200]
    shutil.rmtree(dest, ignore_errors=True); return r
def load(which=None):
    """which: a file with one store path (HASH or HASH-NAME) at the start of each line. Without it: every package of today.jsonl with a hit"""
    want = [l.split()[0] for l in open(which) if l.strip()] if which else sorted({r['store'] for l in open(at('today.jsonl')) for r in [json.loads(l)] if r.get('load')})
    done = {json.loads(l)['store'][:32] for l in open(at('content.jsonl')) if '"error"' not in l} if os.path.exists(at('content.jsonl')) else set(); want = [w for w in dict.fromkeys(want) if w[:32] not in done]
    part, parts = map(int, os.environ.get('PART', '0/1').split('/')); want = want[part::parts]
    with multiprocessing.Pool(int(os.environ.get('JOBS', '4')), maxtasksperchild=1) as pool, open(at('content.jsonl'), 'a') as out:
        for n, r in enumerate(pool.imap_unordered(load_one, want), 1):
            out.write(json.dumps(r) + '\n'); out.flush(); print(n, 'of', len(want), r['store'][33:], len(r['files']), 'files', r.get('error', ''), flush=True)

# ---------------------------------------------------------------- 4. table
CHANNEL_NAMES = {'OpenSSL': r'openssl(_\d[\d_]*)?$', 'BoringSSL': r'boringssl$', 'AWS-LC': r'aws-lc$', 'LibreSSL': r'libressl(_\d[\d_]*)?$', 'mbedTLS': r'mbedtls(_\d[\d_]*)?$', 'GnuTLS': r'gnutls$', 'nettle': r'nettle(_\d)?$', 'Libgcrypt': r'libgcrypt$', 'NSS': r'nss(_latest|_esr|_\d+_\d+)?$', 'libsodium': r'libsodium$',
    'libssh': r'libssh$', 'libssh2': r'libssh2$', 'Botan': r'botan\d?$', 'Crypto++': r'cryptopp$', 'LibTomCrypt': r'libtomcrypt$', 's2n-tls': r's2n-tls$', 'liboqs': r'liboqs$', 'BearSSL': r'bearssl$', 'leancrypto': r'leancrypto$'}
SCANNER = {'Mbed TLS': 'mbedTLS', 'mbed TLS': 'mbedTLS', 'libgcrypt': 'Libgcrypt'}
def lines(pattern): return [json.loads(l) for f in sorted(glob.glob(at(pattern))) for l in open(f)]
def sure(lib, version, proof, need):
    if lib == 'interface of OpenSSL': return False  # offers the functions of OpenSSL, but does not say which library it is
    return not (lib == 'Crypto++' and any('cryptopp' in n for n in need))  # its headers leave type names in every program that uses it
def tracked():
    """{package: issue} for the names in the two open lists of nixpkgs: OpenSSL (570550), Electron and Chromium (559231)"""
    out = {}
    for n in (570550, 559231):
        f = at(f'issue-{n}.json')
        if not os.path.exists(f): subprocess.run(['curl', '-4', '-sSL', '--fail', '-m', '60', '-o', f, f'https://api.github.com/repos/NixOS/nixpkgs/issues/{n}'], check=True)
        for m in re.finditer(r'^(?:\* \[.\] ~*|\|)([\w.+-]*?\w)(?:\.out)?~*\s*(?::|\||$)', json.load(open(f))['body'].replace('\r', ''), re.M):
            if m[1] != 'attribute': out[m[1]] = f'{out[m[1]]} #{n}' if m[1] in out else f'#{n}'
    return out
def rows(found, attrs, today_rows):
    """one row for each library in each file"""
    their = tracked(); have = {lib: sorted({re.sub('-unstable-.*', '', v['version']) for a, v in attrs.items() if re.match(p, a) and v['version']}) for lib, p in CHANNEL_NAMES.items()}; out = []; doubt = []
    for t in today_rows:
        c = found.get(t.get('store', '')[:32])
        if not c: continue
        seen = {(SCANNER.get(m[1], m[1]), '/' + f): m[2] for n, v, files in c['scanner'] for m in [re.match(r'(.+?) (\d[\w.+-]*)$', n)] if m for f in files}
        a = attrs.get(t['attr'], {})
        for path, size, sha, system_, libs, need, crates, paths, *marks in c['files']:
            for lib, (version, proof) in libs.items():
                f = path.rsplit('/', 1)[-1]; named = family(path)
                row = {'package': t['attr'], 'version': a.get('version') or '', 'library': lib, 'library_version': version, 'version_in_channel': ' '.join(have.get(lib, [])),
                    'differs': '' if not version or not have.get(lib) or version.startswith(('crate', 'in ')) else 'no' if version in have[lib] else 'yes', 'file': path,
                    'form': 'in an archive' if '!/' in path else 'library file' if named or CODE.search(f) else 'in a program', 'system': system_, 'found_by': 'name and content' if named and not named.startswith('in: ') else 'content',
                    'proof': proof, 'scanner_names_it': seen.get((lib, path), ''), 'upstream_binary': 'yes' if a.get('binary') else '', 'unpacked_inside': 'yes' if t['inside'] else '', 'in_list_of': their.get(t['attr'], ''), 'size': size, 'sha256_start': sha, 'store_path': '/nix/store/' + t['store'], 'nix_file': a.get('file') or ''}
                (out if sure(lib, version, proof, need) else doubt).append(row)
    return sorted({json.dumps(r) for r in out}), sorted({json.dumps(r) for r in doubt}), have
def rust_table():
    """rust.json and rust.csv: the cryptography in every program that is built with cargo"""
    attrs = json.load(open(at(CHANNEL + '.attrs.json'))); name = {l[:32]: l.split()[1] for l in open(at('rust.txt'))}; out = []; C = [c for c in lines('rust-content*.jsonl')]; read = {c['store'][:32] for c in C if 'error' not in c}
    for c in C:
        for path, size, sha, system_, libs, need, noted, paths, *marks in c['files']:
            if system_ != 'linux x86_64' or '!/' in path: continue
            get = lambda l, k: ' '.join(sorted({x.split()[1] for x in l if x.split()[0] == k}))
            row = {'package': name[c['store'][:32]], 'version': (attrs.get(name[c['store'][:32]]) or {}).get('version') or '', 'file': path}
            for k in ('rustls', 'ring', 'aws-lc-rs'): row[k + '_noted'] = get(noted, k); row[k + '_by_path'] = get(paths, k)
            row['aws_lc'] = 'built in' if 'AWS-LC' in libs else 'linked' if 'aws-lc-sys' in {x.split()[0] for x in noted + paths} and any(re.match(r'lib(crypto|ssl)\.so$', n) for n in need) else ''
            row['openssl'] = 'built in ' + libs['OpenSSL'][0] if 'OpenSSL' in libs else 'linked' if any(re.match(r'lib(crypto|ssl)\.so\.\d', n) for n in need) else ''
            row['ring_built_in'] = 'yes' if 'ring' in libs else ''; row['others_built_in'] = ' '.join(sorted(set(libs) - {'AWS-LC', 'OpenSSL', 'ring', 'interface of OpenSSL'})); row['links'] = ' '.join(need); row['size'] = size; row['store_path'] = '/nix/store/' + c['store']
            if any(row[k] for k in row if k not in ('package', 'version', 'file', 'links', 'size', 'store_path')): out.append(row)
    out.sort(key=lambda r: (r['package'].lower(), r['file'])); json.dump({'programs_read': len(read), 'not_loaded': {c['store']: c['error'] for c in C if 'error' in c and c['store'][:32] not in read}, 'files': out}, open('rust.json', 'w'), indent=1)
    with open('rust.csv', 'w', newline='') as f: w = csv.DictWriter(f, list(out[0])); w.writeheader(); w.writerows(out)
    P = lambda f: len({r['package'] for r in out if f(r)}); print('Rust:', len(read), 'packages read;', *(f'{k}: {P(lambda r: r[k])};' for k in ('rustls_noted', 'rustls_by_path', 'ring_noted', 'ring_by_path', 'ring_built_in', 'aws-lc-rs_noted', 'aws_lc', 'openssl')))
def table():
    attrs = json.load(open(at(CHANNEL + '.attrs.json'))); commit = open(at(CHANNEL + '.git-revision')).read().strip(); date = open(at('date.txt')).read().strip() if os.path.exists(at('date.txt')) else ''
    T = lines('today.jsonl'); C = {c['store'][:32]: c for c in lines('content*.jsonl') if 'error' not in c}; bad = {c['store']: c['error'] for c in lines('content*.jsonl') if 'error' in c and c['store'][:32] not in C}
    good, doubt, have = rows(C, attrs, T); good = [json.loads(r) for r in good]; doubt = [json.loads(r) for r in doubt]; good.sort(key=lambda r: (r['package'].lower(), r['library'], r['file']))
    looked = sorted({t['attr'] for t in T if t.get('store', '')[:32] in C}); hit = {r['package'] for r in good}
    json.dump({'channel': CHANNEL, 'commit': commit, 'date': date, 'versions_in_channel': have, 'copies': good, 'looked_into_without_a_copy': [a for a in looked if a not in hit], 'not_sure_and_left_out': doubt, 'not_loaded': bad}, open('data.json', 'w'), indent=1)
    with open('data.csv', 'w', newline='') as f: w = csv.DictWriter(f, list(good[0])); w.writeheader(); w.writerows(good)
    def count(rs): return len({r['package'] for r in rs}), len({(r['store_path'], r['file']) for r in rs})
    here = [r for r in good if r['system'] == 'linux x86_64']; print(CHANNEL, commit, date); print('looked into', len(looked), 'packages; with a copy', len(hit), '; of these for linux x86_64', len({r['package'] for r in here}), '; not sure', len(doubt), '; not loaded', len(bad))
    print('\n| library | packages | files | versions in the copies | in the channel |\n|---|---|---|---|---|')
    for lib in sorted({r['library'] for r in here}, key=lambda l: -count([r for r in here if r['library'] == l])[0]):
        rs = [r for r in here if r['library'] == lib]; v = collections.Counter(); [v.update([x]) for x in {(r['package'], r['library_version']) for r in rs if r['library_version']}]; n = collections.Counter(x[1] for x in v)
        print(f"| {lib} | {count(rs)[0]} | {count(rs)[1]} | {', '.join(f'{k} ({c})' for k, c in sorted(n.items(), key=lambda x: (-x[1], x[0]))[:14])} | {', '.join(have.get(lib, []))} |")

if __name__ == '__main__':
    os.makedirs(WORK, exist_ok=True); c, a = sys.argv[1] if len(sys.argv) > 1 else '', sys.argv[2:]
    if c == 'names': names(*a)
    elif c == 'today': today(*a)
    elif c == 'rust': rust()
    elif c == 'load': load(*a)
    elif c == 'table': table(); rust_table() if glob.glob(at('rust-content*.jsonl')) else None
    else: sys.exit(__doc__)
