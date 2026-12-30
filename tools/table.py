"""table.py FOLDER...: the results of measure.py as tables in Markdown, one row for each Android version and way."""
import json
import pathlib
import re
import sys

WAY = {
    ('HttpsURLConnection', 'platform', False): 'HttpsURLConnection',
    ('HttpsURLConnection', 'platform', True): 'HttpsURLConnection, property set',
    ('HttpsURLConnection', 'first', False): 'HttpsURLConnection, Conscrypt 2.10.0 in the app as first provider',
    ('HttpsURLConnection', 'given', False): 'HttpsURLConnection, Conscrypt 2.10.0 in the app as default socket factory',
    ('OkHttp', 'platform', False): 'OkHttp',
    ('OkHttp', 'platform', True): 'OkHttp, property set',
    ('OkHttp', 'first', False): 'OkHttp, Conscrypt 2.10.0 in the app as first provider',
    ('OkHttp', 'given', False): 'OkHttp, Conscrypt 2.10.0 in the app for this client',
    ('WebView', 'platform', False): 'WebView',
    ('HttpEngine', 'platform', False): 'HttpEngine',
}


def measured(case):
    return bool(case['connections']) and not case['answer'].startswith('NO ANSWER')


def works(case):
    return case['answer'].startswith('200 ')


def seen(case):
    """What the wire says about the last connection of a case that got an answer from the server."""
    for connection in reversed(case['connections']):
        answer = connection['answer']
        if answer.get('group'):
            return f"{answer['version']}, {answer['group']}" + (' after a second try' if len(connection['client_hello']) > 1 else '')
    for connection in reversed(case['connections']):
        if connection['answer'].get('alert'):
            return f"alert {connection['answer']['alert']}"
    return 'nothing' if case['connections'] else 'no connection'


def plain(answer):
    """An error without the addresses in memory, they differ each time."""
    return re.sub(r'0x[0-9a-f]{5,}', '0x..', answer.removeprefix('FAILED ')).replace('|', '/')[:600]


def cell(case):
    if case is None:
        return '-'
    if not measured(case):
        return 'not measured'
    return seen(case) if works(case) else f'**no**: {seen(case)}'


def trust(case):
    if case is None or not measured(case):
        return '-' if case is None else 'not measured'
    return ('works' if works(case) else 'refused') + ('' if works(case) == (case['wanted'] == 'works') else ' (**not as wanted**)')


def table(head, rows):
    print('| ' + ' | '.join(head) + ' |\n|' + '---|' * len(head))
    for row in rows:
        print('| ' + ' | '.join(str(c) for c in row) + ' |')
    print()


def main(folders):
    runs = []
    for folder in folders:
        if not (folder / 'cases.jsonl').exists():
            print(f'{folder.name}: no result, see the log of this job\n')
            continue
        facts = json.loads((folder / 'device.json').read_text())
        cases = [json.loads(line) for line in (folder / 'cases.jsonl').read_text().splitlines()]
        image = folder.name.split('-', 1)[-1]  # api-36-ext19: the number is the API level of the image, ext the level of its modules
        facts['android'] += f' ({image})'
        runs.append((float(re.match(r'[0-9.]+|', image).group(0) or 0), image, facts, cases))
    runs = [run[2:] for run in sorted(runs, key=lambda run: run[:2])]

    print('### The devices\n')
    table(['Android (image)', 'API', 'Security patch', 'Conscrypt module', 'WebView', 'App targets'],
          [(f['android'], f['api_full'] or f['api'], f['patch'], f['conscrypt'], f['webview'], f['target']) for f, _ in runs])

    print('### What the app offers, and what it gets\n')
    print('Key shares are the parts that the first message already carries. "property set": `jdk.tls.namedGroups`.\n')
    rows = []
    for facts, cases in runs:
        for key, way in WAY.items():
            mine = {c['server']: c for c in cases if c['kind'] == 'key exchange' and (c['client'], c['tls'], bool(c['groups'])) == key}
            if not mine:
                continue
            first = next((c['client_hello'][0] for m in mine.values() for c in m['connections'] if c['client_hello']), None)
            offer = ' '.join(first['groups']) if first else '?'
            shares = ' '.join(f'{n} ({size})' for n, size in first['shares']) if first else '?'
            size = first['bytes'] if first else '?'
            rows.append((facts['android'], way, offer, shares, size, *(cell(mine.get(s)) for s in ('any', 'hybrid only', 'classical', 'TLS 1.2'))))
    table(['Android', 'Client', 'Groups in the ClientHello', 'Key shares (bytes)', 'ClientHello (bytes)', 'Server with OpenSSL 3.5, as it comes',
           'Server with only X25519MLKEM768', 'Server without the hybrid', 'Server with only TLS 1.2'], rows)

    print('### Certificates\n')
    rows = []
    whats = list(dict.fromkeys(c['what'] for _, cases in runs for c in cases if c['kind'] == 'trust'))
    for facts, cases in runs:
        for key, way in WAY.items():
            mine = {c['what']: c for c in cases if c['kind'] == 'trust' and (c['client'], c['tls'], bool(c['groups'])) == key}
            if mine:
                rows.append((facts['android'], way, *(trust(mine.get(w)) for w in whats)))
    if rows:
        table(['Android', 'Client', *whats], rows)

    print('### Every error, word for word\n')
    errors = {}
    for facts, cases in runs:
        for c in cases:
            if measured(c) and not works(c):
                errors.setdefault((c['kind'], c['what'] or c['server'], c['client'], plain(c['answer'])), []).append(facts['android'] + ' ' + c['tls'] + (' property' if c['groups'] else ''))
    table(['Server or certificate', 'Client', 'Error', 'Seen on'], [(w, c, a, ', '.join(dict.fromkeys(on))) for (_, w, c, a), on in errors.items()])


if __name__ == '__main__':
    main([pathlib.Path(a) for a in sys.argv[1:]])
