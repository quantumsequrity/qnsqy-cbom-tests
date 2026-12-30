"""What a hand on the phone would do: look at the screen, tap, type. And one line of JavaScript inside the app's WebView."""
import base64
import json
import os
import re
import socket
import struct
import subprocess
import time
import urllib.request
import xml.etree.ElementTree as tree


def adb(*command, timeout=120):
    done = subprocess.run(['adb', *command], capture_output=True, text=True, timeout=timeout, errors='replace')
    return (done.stdout + done.stderr).strip()


def shell(line, timeout=120):
    return adb('shell', line, timeout=timeout)


def screen():
    """The nodes on the screen, as far as uiautomator sees them."""
    for _ in range(3):
        text = shell('uiautomator dump /sdcard/screen.xml > /dev/null 2>&1; cat /sdcard/screen.xml')
        try:
            return list(tree.fromstring(text[text.index('<?xml'):]).iter('node'))
        except (ValueError, tree.ParseError):
            time.sleep(2)
    return []


def find(test, seconds=60):
    end = time.time() + seconds
    while True:
        for node in screen():
            if test(node.attrib):
                return node.attrib
        if time.time() > end:
            raise TimeoutError('not on the screen: ' + ' | '.join(n.get('text') or n.get('content-desc') or '' for n in screen() if n.get('text') or n.get('content-desc')))
        time.sleep(1)


def tap(node):
    left, top, right, bottom = map(int, re.findall(r'\d+', node['bounds']))
    shell(f'input tap {(left + right) // 2} {(top + bottom) // 2}')


def picture(path):
    with open(path, 'wb') as file:
        subprocess.run(['adb', 'exec-out', 'screencap', '-p'], stdout=file, timeout=60)


def log(pattern, seconds):
    """The first line of the device's log that fits the pattern, or None."""
    end = time.time() + seconds
    while time.time() < end:
        for line in adb('logcat', '-d', '-v', 'brief').splitlines():
            if re.search(pattern, line):
                return line
        time.sleep(1)
    return None


def javascript(package, expression, seconds=60):
    """Evaluates an expression (a promise too) in the page that the app shows, over the debug port of its WebView."""
    end = time.time() + seconds
    while True:
        pid = shell(f'pidof {package}').split()
        if pid and f'webview_devtools_remote_{pid[0]}' in shell('cat /proc/net/unix'):
            break
        if time.time() > end:
            raise TimeoutError('no WebView with a debug port')
        time.sleep(1)
    adb('forward', 'tcp:9222', f'localabstract:webview_devtools_remote_{pid[0]}')
    page = next(p for p in json.load(urllib.request.urlopen('http://127.0.0.1:9222/json', timeout=20)) if p['type'] == 'page')
    path = '/' + page['webSocketDebuggerUrl'].split('/', 3)[3]
    s = socket.create_connection(('127.0.0.1', 9222), 20)
    s.settimeout(seconds)
    s.sendall((f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
               f'Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
    stream = s.makefile('rb')
    while stream.readline().strip():
        pass
    message = json.dumps({'id': 1, 'method': 'Runtime.evaluate',
                          'params': {'expression': expression, 'awaitPromise': True, 'returnByValue': True}}).encode()
    mask = os.urandom(4)
    size = bytes([0x80 | len(message)]) if len(message) < 126 else bytes([0x80 | 126]) + struct.pack('>H', len(message))
    s.sendall(b'\x81' + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(message)))
    text = b''
    while True:
        first, second = stream.read(2)
        length = second & 127
        if length > 125:
            length = int.from_bytes(stream.read(2 if length == 126 else 8), 'big')
        part = stream.read(length)
        if first & 0x0f > 2:  # not a part of a message
            continue
        text += part
        if first & 0x80:
            answer = json.loads(text)
            text = b''
            if answer.get('id') == 1:
                s.close()
                result = answer.get('result', answer)
                if 'exceptionDetails' in result or 'result' not in result:
                    raise RuntimeError(json.dumps(result)[:600])
                return result['result'].get('value')
