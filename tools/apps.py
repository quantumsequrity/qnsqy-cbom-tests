"""apps.py OUT: starts both apps, as their source is and with the line of patches/, and points each at the three servers.

Needs: a running device (adb), apks/ from build.sh, the server of tools/nginx.conf on this machine.
Writes OUT/device.json, OUT/results.jsonl (one line for each trial) and a picture of the screen for each trial.
"""
import json
import pathlib
import re
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from phone import adb, find, javascript, log, picture, screen, shell, tap  # noqa: E402
from record import Recorder  # noqa: E402

SERVERS = {'hybrid only': 8444, 'any': 8443, 'classical': 8445}
JELLYFIN, FLOCCUS = 'org.jellyfin.mobile.debug', 'org.handmadeideas.floccus'


def start(package, activity):
    shell(f'am force-stop {package}')
    shell(f'pm clear {package}')  # takes the permissions away too
    shell(f'pm grant {package} android.permission.POST_NOTIFICATIONS')  # else, from Android 13 on, a question on the screen waits for a tap
    if package == FLOCCUS:  # else, from Android 14 on, its first notification opens the page "Alarms & reminders", and the sync waits behind it
        shell(f'appops set {package} SCHEDULE_EXACT_ALARM allow')
    shell('logcat -c')
    said = shell(f'am start -W -n {package}/{activity}')
    if 'Error' in said:
        raise RuntimeError(said)


def jellyfin(address, access):
    """The address goes into the first screen. When the app takes it, the page of the server follows, in the WebView."""
    start(JELLYFIN, 'org.jellyfin.mobile.MainActivity')
    tap(find(lambda n: n['class'] == 'android.widget.EditText'))
    time.sleep(1)
    shell(f'input text {address}')
    find(lambda n: n['class'] == 'android.widget.EditText' and address in n['text'], 20)
    shell('input keyevent ENTER')
    line = log('Found valid server at|No valid servers found', 60)
    if line is None:
        return {'works': False, 'said': 'no line in the log after 60 seconds'}
    said = re.sub(r'^.*?\): ', '', line)
    if 'Found valid server' not in line:
        time.sleep(2)
        shown = [n.get('text') for n in screen() if 'nable to' in n.get('text', '') or 'annot' in n.get('text', '')]
        return {'works': False, 'said': said, 'shown': shown}
    for _ in range(60):  # until the page of the server has come
        if re.search(r'\| 200 \| GET /web/.*Mozilla', access.read_text()):
            break
        time.sleep(1)
    time.sleep(15)
    return {'works': True, 'said': said}


def floccus(address, access):
    """A WebDAV profile through the store of the app, then a sync, as after a tap on its button."""
    start(FLOCCUS, '.MainActivity')
    for _ in range(60):
        if javascript(FLOCCUS, "typeof window.floccus === 'object' && !!window.floccus.$store"):
            break
        time.sleep(1)
    plugin = javascript(FLOCCUS, f"""Capacitor.nativePromise('CapacitorHttp', 'request', {{method: 'GET', url: '{address}/dav/hello.txt'}})
        .then(r => r.status + ' ' + r.data, e => 'FAILED ' + (e.message || e))""")
    data = json.dumps({'type': 'webdav', 'url': f'{address}/dav/', 'username': 'probe', 'password': 'probe', 'bookmark_file': 'bookmarks.xbel'})
    sync = javascript(FLOCCUS, f"""(async () => {{
        const store = window.floccus.$store
        const id = await store.dispatch('CREATE_ACCOUNT', {data})
        window.floccus.$router.push({{name: 'TREE', params: {{accountId: id}}}})
        await store.dispatch('TRIGGER_SYNC', id)
        for (let i = 0; i < 90; i++) {{
            await new Promise(resolve => setTimeout(resolve, 1000))
            await store.dispatch('LOAD_ACCOUNTS')
            const now = store.state.accounts[id] && store.state.accounts[id].data
            if (now && !now.syncing && (now.error || now.lastSync)) return now.error ? 'FAILED ' + now.error : 'synced'
        }}
        return 'no end after 90 seconds'
    }})()""", 120)
    if sync != 'synced' and not sync.startswith('FAILED '):
        raise RuntimeError(f'{sync}, the request alone: {plugin}')
    return {'works': sync == 'synced', 'said': sync, 'plugin': plugin}


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    access = out / 'nginx-access.log'
    recorder = Recorder()
    for server, port in SERVERS.items():
        recorder.relay(port, port + 10000, server)
        folder = pathlib.Path('files', str(port + 10000), 'dav')
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o777)
        (folder / 'hello.txt').write_text('hello')
    facts = {k: shell(f'getprop {v}') for k, v in {
        'android': 'ro.build.version.release_or_codename', 'api': 'ro.build.version.sdk_full', 'patch': 'ro.build.version.security_patch', 'build': 'ro.build.fingerprint'}.items()}
    modules = shell('pm list packages --apex-only --show-versioncode').splitlines()
    facts['conscrypt'] = next((m.removeprefix('package:') for m in modules if 'conscrypt' in m), '?')
    (out / 'device.json').write_text(json.dumps(facts, indent=1) + '\n')
    print(json.dumps(facts, indent=1), flush=True)

    system, number, lost = shell('pidof system_server'), 0, []
    with (out / 'results.jsonl').open('w') as file:
        for name, app, package in (('jellyfin', jellyfin, JELLYFIN), ('floccus', floccus, FLOCCUS)):
            for build in ('source', 'line'):
                adb('uninstall', package)
                said = adb('install', '-g', f'apks/{name}/{build}.apk', timeout=300)
                if 'Success' not in said:
                    raise RuntimeError(said)
                for server, port in SERVERS.items():
                    number += 1
                    recorder.label = number
                    folder = pathlib.Path('files', str(port + 10000), 'dav')
                    for old in folder.glob('bookmarks*'):  # every sync begins with an empty folder
                        old.unlink()
                    before = len(access.read_text().splitlines()) if access.exists() else 0
                    for _ in range(2):
                        try:
                            result = app(f'https://10.0.2.2:{port}', access)
                            break
                        except (TimeoutError, RuntimeError, OSError, StopIteration, ValueError) as error:
                            result = {'works': None, 'said': f'the trial itself failed: {type(error).__name__}: {error}'}
                            print(result['said'][:600], flush=True)
                    if result['works'] is None:
                        lost.append(number)
                    picture(out / f'{number:02}-{name}-{build}-{server.replace(" ", "-")}.png')
                    shell(f'am force-stop {package}')
                    time.sleep(2)
                    requests = {}
                    for line in access.read_text().splitlines()[before:]:
                        peer, _, version, group, status, request, agent = line.split(' | ', 6)
                        requests.setdefault(int(peer), []).append({'tls': version, 'group': group, 'status': status, 'request': request, 'agent': agent})
                    connections = [{**{k: v for k, v in c.items() if k != 'label'}, 'requests': requests.get(c['port'], [])} for c in recorder.of(number)]
                    written = {p.name: p.stat().st_size for p in sorted(folder.glob('bookmarks*'))}
                    file.write(json.dumps({'trial': number, 'app': name, 'build': build, 'server': server, **result, 'files': written, 'connections': connections}) + '\n')
                    file.flush()
                    print(f'{number}/12 {name} | {build} | {server}: {json.dumps(result)[:900]} | {written} | {len(connections)} connections', flush=True)
    if shell('pidof system_server') != system:
        print('Android has started again in between')
    if lost:
        sys.exit(f'not measured: {lost}')


if __name__ == '__main__':
    main(pathlib.Path(sys.argv[1]))
