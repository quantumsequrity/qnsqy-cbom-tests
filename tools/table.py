"""table.py FOLDER...: the results of apps.py as tables in Markdown."""
import json
import pathlib
import sys

BUILD = {'source': 'as its source is', 'line': 'with the line'}
CONNECTS = {True: 'works', False: '**does not connect**', None: 'not measured'}
SERVERS = {'hybrid only': 'Server with only X25519MLKEM768', 'any': 'Server with OpenSSL 3.5, as it comes', 'classical': 'Server without the hybrid'}


def maker(connection):
    """Which part of the app made a connection. The server knows the name of the program only after a complete handshake."""
    agents = {r['agent'] for r in connection['requests']}
    return ', '.join(sorted(agents)) or '-'


def outcome(answer):
    if answer.get('group'):
        return f"{answer['version']}, {answer['group']}"
    return f"alert {answer['alert']}" if answer.get('alert') else 'no answer'


def row(cells):
    print('| ' + ' | '.join(' '.join(str(c).replace('|', '/').split()) for c in cells) + ' |')


def main(folders):
    print('### What a user gets\n')
    row(['Android', 'Conscrypt module', 'App', 'Build', *SERVERS.values()])
    print('|' + '---|' * 7)
    everything = []
    for folder in folders:
        if not (folder / 'results.jsonl').exists():
            print(f'\n{folder.name}: no result, see the log of this job\n')
            continue
        facts = json.loads((folder / 'device.json').read_text())
        trials = [json.loads(line) for line in (folder / 'results.jsonl').read_text().splitlines()]
        android = f"{facts['android']} ({folder.name})"
        everything += [(android, t) for t in trials]
        for app in ('jellyfin', 'floccus'):
            for build in BUILD:
                mine = {t['server']: t for t in trials if (t['app'], t['build']) == (app, build)}
                if mine:
                    row([android, facts['conscrypt'].split(':')[-1], app, BUILD[build],
                         *(CONNECTS[mine[s]['works']] if s in mine else 'not measured' for s in SERVERS)])
    print('\n### Every connection\n')
    row(['Android', 'App', 'Build', 'Server', 'Groups in the ClientHello', 'Answer', 'Program, as the server sees it', 'Connections'])
    print('|' + '---|' * 8)
    for android, t in everything:
        seen = {}
        for c in t['connections']:
            groups = ' '.join(c['client_hello'][0]['groups']) if c['client_hello'] else 'no ClientHello'
            key = (groups, outcome(c['answer']) + (', after a second try' if len(c['client_hello']) > 1 else ''), maker(c))
            seen[key] = seen.get(key, 0) + 1
        for key, count in seen.items():
            row([android, t['app'], BUILD[t['build']], t['server'], *key, count])
    print('\n### What the apps said\n')
    row(['Android', 'App', 'Build', 'Server', 'Result', 'Request with CapacitorHttp alone'])
    print('|' + '---|' * 6)
    for android, t in everything:
        row([android, t['app'], BUILD[t['build']], t['server'], (t['said'] or '')[:500], t.get('plugin', '-')])


if __name__ == '__main__':
    main([pathlib.Path(a) for a in sys.argv[1:]])
