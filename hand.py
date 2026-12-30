"""hand.py: shows the raw bytes behind hits that are picked by chance, so that a person can judge each of them.
  python3 hand.py [NUMBER [SEED [FILES [LIBRARY]]]]   reads WORK/FILES (default content*.jsonl), loads the packages again, writes WORK/hand.txt
With a LIBRARY it takes only this one, one file for each package, only files for Linux on x86_64, and nothing out of an archive.
It uses other tools than make.py for the proof: file, readelf, nm and strings of the system."""
import glob, io, json, os, random, re, subprocess, sys, zipfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make
WORDS = {'OpenSSL': 'OpenSSL [0-9]', 'BoringSSL': 'boringssl', 'AWS-LC': 'aws-lc', 'ring': 'ring-0', 'rustls': 'rustls-0', 'LibreSSL': 'LibreSSL', 'mbedTLS': 'mbed ?tls', 'wolfSSL': 'wolfssl|wolfcrypt', 'libsodium': 'sodium_', 'GnuTLS': 'gnutls_[gc]|^3\\.[0-9]+\\.[0-9]+$',
         'NSS': 'Version: NSS|NSS_Init', 'Libgcrypt': 'Libgcrypt [0-9]', 'nettle': 'nettle_(sha256|aes)', 'Botan': 'Botan', 'LibTomCrypt': 'tomcrypt', 'Crypto++': 'CryptoPP', 's2n-tls': 's2n_', 'libssh2': 'libssh2_', 'libssh': 'libssh_[0-9]|ssh_new', 'liboqs': 'OQS_KEM', 'BearSSL': 'br_ssl_'}
def run(*c, data=None): return subprocess.run(c, input=data, capture_output=True).stdout.decode(errors='replace')
def main(n=20, seed=598096, files='content*.jsonl', only=''):
    hits = sorted({(r['store'], f[0], lib, f[4][lib][0], f[4][lib][1]) for p in glob.glob(make.at(files)) for l in open(p) for r in [json.loads(l)] for f in r['files'] for lib in f[4] if lib != 'interface of OpenSSL'}
        | {(r['store'], f[0], 'rustls', x.split()[1], 'source path') for p in glob.glob(make.at(files)) if 'rust' in files for l in open(p) for r in [json.loads(l)] for f in r['files'] for x in f[7] if x.startswith('rustls ')})
    if only: here = {(r['store'], f[0]) for p in glob.glob(make.at(files)) for l in open(p) for r in [json.loads(l)] for f in r['files'] if f[3] == 'linux x86_64' and '!/' not in f[0] and not r['store'].endswith('-extracted')}; hits = sorted({h[0]: h for h in reversed(hits) if h[2] == only and h[:2] in here}.values())
    pick = random.Random(int(seed)).sample(hits, min(int(n), len(hits))); out = open(make.at('hand.txt'), 'w'); print(len(hits), 'hits, picked', len(pick), file=out)
    for k, (store, path, lib, version, proof) in enumerate(pick, 1):
        dest = make.at('hand', store[:32])
        make.fetch([store[:32] + '.narinfo']); i = make.narinfo(store[:32]); outer, *inner = path.split('!/'); f = dest + outer
        if not os.path.exists(f):
            c = subprocess.Popen(['curl', '-4', '-sS', '--fail', '-m', '1500', make.CACHE + i['URL']], stdout=subprocess.PIPE); u = subprocess.Popen({'xz': ['xz', '-dc'], 'none': ['cat']}.get(i['Compression'], ['zstd', '-dcq']), stdin=c.stdout, stdout=subprocess.PIPE); c.stdout.close(); os.makedirs(dest, exist_ok=True); make.nar(u.stdout, dest)
        d = open(f, 'rb').read()
        for m in inner: d = zipfile.ZipFile(io.BytesIO(d)).read(m)
        t = make.at('hand', 'file'); open(t, 'wb').write(d)
        print(f'\n=== {k}. {store[33:]} | {path} | claimed: {lib} {version or "(no version)"} | proof of make.py: {proof}', file=out)
        print('file:', run('file', '-b', t)[:160].strip(), '| bytes', len(d), file=out)
        print('links to:', ' '.join(x.split('[')[1].split(']')[0] for x in run('readelf', '-dW', t).splitlines() if '(NEEDED)' in x)[:300], file=out)
        s = run('strings', '-a', '-n', '6', t).splitlines(); w = re.compile(WORDS.get(lib, lib), re.I); g = [x.strip()[:110] for x in s if w.search(x)]; g.sort(key=lambda x: version not in x) if version else None  # first the lines with the version
        print(f'{len(g)} texts of the library, among them:', file=out)
        for x in list(dict.fromkeys(g))[:9]: print('   ', x, file=out)
        print('compilers:', ' | '.join(dict.fromkeys(x.split(']', 1)[1].strip() for x in run('readelf', '-p', '.comment', t).splitlines() if x.strip().startswith('[')))[:300], file=out)
        print('paths of the build:', ' | '.join(list(dict.fromkeys(x[:100] for x in s if x.startswith('/build/')))[:3]), file=out)
        y = [x for x in run('nm', '-D', '--defined-only', t).splitlines() if re.search(r' (EVP_EncryptInit_ex|SSL_new|sodium_init|gnutls_global_init|nettle_sha256_digest|NSS_Init|NSC_Initialize|gcry_check_version|mbedtls_ssl_init|ssh_new|libssh2_session_init_ex|CRYPTO_library_init)\b', x)]
        print('functions it offers to others:', '; '.join(y)[:300] or 'none of the well-known ones', file=out)
    out.close(); print(open(make.at('hand.txt')).read())
if __name__ == '__main__': main(*sys.argv[1:])
