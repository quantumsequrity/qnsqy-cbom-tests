"""measure.py OUT [small]: asks the app for one connection after the other and writes down what stood on the wire.

Needs: a running device (adb), the app on it, the server of tools/nginx.conf on this machine.
Writes OUT/device.json and OUT/cases.jsonl, one line for each case.
"""
import json
import pathlib
import re
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from record import Recorder  # noqa: E402

SERVERS = {'any': 8443, 'hybrid only': 8444, 'classical': 8445, 'TLS 1.2': 8446, 'file CA': 8447, 'other name': 8448}
LIST = 'X25519MLKEM768,X25519,secp256r1,secp384r1'
WAYS = [  # client, TLS library, value of jdk.tls.namedGroups
    ('HttpsURLConnection', 'platform', None),
    ('HttpsURLConnection', 'platform', LIST),
    ('HttpsURLConnection', 'first', None),
    ('HttpsURLConnection', 'given', None),
    ('OkHttp', 'platform', None),
    ('OkHttp', 'platform', LIST),
    ('OkHttp', 'first', None),
    ('OkHttp', 'given', None),
    ('WebView', 'platform', None),
    ('HttpEngine', 'platform', None),
]
TRUST = [  # what it is, address, server, what has to happen
    ('authority added by the user', '10.0.2.2', 'any', 'works'),
    ('authority named only in the file of the app', '127.0.0.1', 'file CA', 'works'),
    ('authority nobody knows', '10.0.2.2', 'file CA', 'is refused'),
    ('certificate for another name', '10.0.2.2', 'other name', 'is refused'),
    ('pin that does not fit', 'localhost', 'any', 'is refused'),
]


def adb(*command, timeout=120):
    done = subprocess.run(['adb', *command], capture_output=True, text=True, timeout=timeout, errors='replace')
    return (done.stdout + done.stderr).strip()


def shell(line, timeout=120):
    return adb('shell', line, timeout=timeout)


def device():
    prop = {k: shell(f'getprop {v}') for k, v in {
        'android': 'ro.build.version.release_or_codename', 'release': 'ro.build.version.release', 'api': 'ro.build.version.sdk',
        'api_full': 'ro.build.version.sdk_full', 'patch': 'ro.build.version.security_patch', 'build': 'ro.build.fingerprint'}.items()}
    prop['android'] = prop['android'] or prop['release']  # Android 10 and older have only the second
    modules = shell('pm list packages --apex-only --show-versioncode')
    prop['conscrypt'] = next((line.removeprefix('package:') for line in modules.splitlines() if 'conscrypt' in line), 'part of the system, no module')
    views = shell('dumpsys webviewupdate')
    found = re.search(r'Current WebView package \(name, version\): \((.+?)\)', views)
    prop['webview'] = found.group(1) if found else '?'
    app = shell('dumpsys package tls.probe')
    prop['target'] = (re.search(r'targetSdk=(\d+)', app) or [None, '?'])[1]
    return prop


def ask(recorder, number, client, tls, groups, address, server):
    recorder.label = number
    line = f"am instrument -w -r -e client '{client}' -e tls '{tls}'" + (f" -e groups '{groups}'" if groups else '')
    line += f" -e url 'https://{address}:{SERVERS[server]}/' tls.probe/.Probe"
    try:
        said = shell(line)
    except subprocess.TimeoutExpired:
        said = 'INSTRUMENTATION_RESULT: answer=FAILED no end after two minutes'
    found = re.search(r'INSTRUMENTATION_RESULT: answer=(.*)', said)
    answer = found.group(1).strip() if found else 'NO ANSWER ' + ' '.join(said.split())[:600]
    for _ in range(30):  # until the relay has seen the end of every connection, at most three seconds
        time.sleep(0.1)
        if not recorder.open:
            break
    load = re.search(r'INSTRUMENTATION_RESULT: load=(\d+)', said)
    return answer, int(load.group(1)) if load else None, [{k: v for k, v in c.items() if k != 'label'} for c in recorder.of(number)]


def main(out, small):
    out.mkdir(parents=True, exist_ok=True)
    recorder = Recorder()
    for server, port in SERVERS.items():
        recorder.relay(port, port + 10000, server)
        adb('reverse', f'tcp:{port}', f'tcp:{port}')  # localhost and 127.0.0.1 on the device lead here too
    facts = device()
    (out / 'device.json').write_text(json.dumps(facts, indent=1) + '\n')
    print(json.dumps(facts, indent=1), flush=True)

    system = shell('pidof system_server')
    ways = [w for w in WAYS if w[0] != 'HttpEngine' or int(facts['api']) >= 34]
    if small:
        ways = [w for w in ways if w[0] == 'HttpsURLConnection' and w[1] == 'platform']
    cases = [('key exchange', None, None, *w, '10.0.2.2', s) for w in ways for s in ('any', 'hybrid only', 'classical', 'TLS 1.2')]
    cases += [('trust', what, wanted, *w, address, s) for w in ways if not w[2] for what, address, s, wanted in TRUST]
    for _ in range(30):  # the network needs a moment after the start of Android
        if ask(recorder, 'before', 'HttpsURLConnection', 'platform', None, '10.0.2.2', 'any')[2]:
            break
        time.sleep(3)
    missing = []
    with (out / 'cases.jsonl').open('w') as file:
        for number, (kind, what, wanted, client, tls, groups, address, server) in enumerate(cases, 1):
            for attempt in range(3):  # no answer or no connection says nothing about TLS: the app could not run or had no network
                answer, load, connections = ask(recorder, f'{number}.{attempt}', client, tls, groups, address, server)
                if connections and not answer.startswith('NO ANSWER'):
                    break
                missing.append(number)
                time.sleep(20)
            file.write(json.dumps({'case': number, 'kind': kind, 'what': what, 'wanted': wanted, 'client': client, 'tls': tls, 'groups': groups,
                                   'server': server, 'answer': answer, 'load_ms': load, 'connections': connections}) + '\n')
            file.flush()
            print(f'{number}/{len(cases)} {client} | {tls} | {"property" if groups else "-"} | {what or server}: {answer[:300]}', flush=True)
    if shell('pidof system_server') != system:
        print('Android has started again in between')
    lost = sorted({n for n in missing if missing.count(n) == 3})
    if lost:
        sys.exit(f'{len(lost)} cases without an answer, not measured: {lost}')


if __name__ == '__main__':
    main(pathlib.Path(sys.argv[1]), 'small' in sys.argv[2:])
