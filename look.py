# A second look at the files of a container image, without qnsqy-cbom: which
# programs and libraries carry OpenSSL, which know a post-quantum key exchange.
import json, re, sys, tarfile
OPENSSL = re.compile(rb'OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:[-+~][0-9A-Za-z.+~-]+)? {1,2}\d{1,2} [A-Z][a-z]{2} 20\d\d')
PQ = re.compile(rb'(?i)x25519[-_ ]?ml-?kem-?768|ml-?kem-?768-?x25519|secp256r1[-_]?ml-?kem-?768')
GO = re.compile(rb'\xff Go buildinf:.{0,64}?(go1\.\d+(?:\.\d+)?|go1\.\d+rc\d+)', re.S)
OTHER = {'BoringSSL': re.compile(rb'BoringSSL'), 'AWS-LC': re.compile(rb'AWS-LC'), 'LibreSSL': re.compile(rb'LibreSSL \d+\.\d+\.\d+'), 'rustls': re.compile(rb'/rustls-\d+\.\d+\.\d+')}
NAMES = {'GnuTLS': r'libgnutls\.so', 'NSS': r'libssl3\.so', 'Mbed TLS': r'libmbedtls\.so', 'wolfSSL': r'libwolfssl\.so', 'libgcrypt': r'libgcrypt\.so', 'OpenSSL': r'lib(crypto|ssl)\.so'}
r = {'openssl': [], 'pq': [], 'go': [], 'other': [], 'java': [], 'os': {}, 'files': 0, 'elf': 0}
with tarfile.open(sys.argv[1]) as t:
    for m in t:
        if not m.isfile(): continue
        r['files'] += 1; n = '/' + m.name.lstrip('./')
        b = t.extractfile(m).read(); elf = b[:4] == b'\x7fELF'; r['elf'] += elf
        if n in ('/etc/os-release', '/usr/lib/os-release'):
            r['os'].update({k: v.strip('"') for k, _, v in (l.partition('=') for l in b.decode('utf-8', 'replace').splitlines()) if k in ('ID', 'VERSION_ID', 'PRETTY_NAME')})
        if n.endswith('/release') and b'JAVA_VERSION=' in b:
            r['java'].append([n, re.search(rb'JAVA_VERSION="([^"]+)"', b).group(1).decode()])
        q = PQ.findall(b)
        if q: r['pq'].append([n, 'program' if elf else 'other', sorted({x.decode().lower() for x in q})[:4]])
        if not elf: continue
        v = sorted({x.decode() for x in OPENSSL.findall(b)})
        if v: r['openssl'].append([n, v, bool(q)])
        g = GO.search(b)
        if g: r['go'].append([n, g.group(1).decode(), b'crypto/tls.' in b, bool(q)])
        for k, x in OTHER.items():
            if x.search(b): r['other'].append([n, k, bool(q)])
        for k, x in NAMES.items():
            if re.search(x, n) and not (k == 'OpenSSL' and v): r['other'].append([n, k + ' (by name)', bool(q)])
json.dump(r, open(sys.argv[2], 'w'), indent=1)
