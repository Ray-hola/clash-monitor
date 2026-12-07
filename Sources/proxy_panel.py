#!/usr/bin/python3 -I
"""Narrow native messaging bridge for the bundled Chromium proxy panel."""
import base64
import hashlib
import http.client
import json
import os
import pathlib
import socket
import struct
import sys
import tempfile
import urllib.parse

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from guard import PANEL_SOCKET_NAME, SUPPORT, UnixController, clash_controller_path, clash_proxies, chromium_paths, entry_listeners, validate_entry
import managed_mihomo

HOST = 'local.clashforclaude.proxy_panel'
GROUP_TYPES = {'selector', 'fallback', 'urltest', 'loadbalance', 'relay'}
MAX_MESSAGE = 48 * 1024


def extension_path(binary):
    return binary.parents[5] / 'Contents/Resources/ProxyPanel'


def extension_id(folder):
    data = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))
    key = base64.b64decode(data['key'], validate=True)
    return hashlib.sha256(key).hexdigest()[:32].translate(str.maketrans('0123456789abcdef', 'abcdefghijklmnop'))


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as file:
        temporary = pathlib.Path(file.name)
        try:
            json.dump(data, file, ensure_ascii=False)
            file.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def configure_panel(binary, profile):
    panel = extension_path(binary)
    if not (panel / 'manifest.json').is_file():
        return
    identifier = extension_id(panel)
    write_json(profile / 'NativeMessagingHosts' / (HOST + '.json'), {
        'name': HOST, 'description': 'Clash Chromium proxy controls', 'type': 'stdio',
        'path': str(pathlib.Path(__file__).resolve()),
        'allowed_origins': ['chrome-extension://' + identifier + '/'],
    })
    marker = profile / '.cfc-proxy-panel-pinned'
    if not marker.exists():
        preferences = profile / 'Default/Preferences'
        try:
            data = json.loads(preferences.read_text(encoding='utf-8')) if preferences.exists() else {}
            pinned = data.setdefault('extensions', {}).setdefault('pinned_extensions', [])
            if identifier not in pinned:
                pinned.append(identifier)
                write_json(preferences, data)
            marker.touch(mode=0o600)
        except (ValueError, AttributeError, TypeError):
            pass  # Preserve malformed user preferences. Chromium's pin control still works.


def groups_view(proxies):
    groups = []
    for name, value in proxies.items():
        kind = str(value.get('type', '')).lower()
        members = value.get('all')
        if kind not in GROUP_TYPES or not isinstance(members, list):
            continue
        nodes = []
        for member in members:
            proxy = proxies.get(member, {})
            history = proxy.get('history') or []
            delay = history[-1].get('delay') if history else None
            nodes.append(dict(name=member, type=proxy.get('type', ''), delay=delay))
        groups.append(dict(name=name, type=value['type'], current=value.get('now'),
                           selectable=kind == 'selector' and (name != 'GLOBAL' or not managed_mihomo.selected()),
                           nodes=nodes))
    return groups


def pick_node(proxies, group, node):
    if not isinstance(group, str) or not isinstance(node, str):
        raise ValueError('无效的代理组或节点')
    selector = proxies.get(group, {})
    if str(selector.get('type', '')).lower() != 'selector' or node not in (selector.get('all') or []):
        raise ValueError('节点不在可手动切换的代理组中')
    current = selector.get('now')
    selector['now'] = node
    try:
        if managed_mihomo.selected():
            validate_entry(entry_listeners(), proxies, managed_mihomo.PORT)
        else:
            validate_entry(entry_listeners(), proxies)
    finally:
        selector['now'] = current
    connection = UnixController(clash_controller_path())
    try:
        path = '/proxies/' + urllib.parse.quote(group, safe='')
        connection.request('PUT', path, json.dumps({'name': node}), {'Content-Type': 'application/json'})
        if connection.getresponse().status not in (200, 204):
            raise ValueError('Clash 拒绝切换节点')
    finally:
        connection.close()


def dispatch(message):
    action = message.get('action') if isinstance(message, dict) else None
    if action in ('status', 'block', 'resume'):
        return gateway_control(action)
    if action not in ('list', 'select'):
        raise ValueError('不支持的代理面板操作')
    proxies = clash_proxies()
    if action == 'select':
        pick_node(proxies, message.get('group'), message.get('node'))
        if managed_mihomo.selected():
            managed_mihomo.remember_choice(pathlib.Path.home(), message['group'], message['node'])
        proxies = clash_proxies()
    return dict(ok=True, groups=groups_view(proxies))


def gateway_control(action):
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(2)
            sock.connect(str(SUPPORT / PANEL_SOCKET_NAME))
            sock.sendall(action.encode('ascii') + b'\n')
            with sock.makefile('rb') as response:
                line = response.readline(128 * 1024)
                if line.endswith(b'\n'):
                    return json.loads(line)
    except (OSError, ValueError):
        pass
    return dict(ok=False, error='无法连接保护控制台，请确认新版 Clash Monitor 正在运行。')


def main():
    source, destination = sys.stdin.buffer, sys.stdout.buffer
    try:
        panel = extension_path(chromium_paths(pathlib.Path.home())[0])
        origin = 'chrome-extension://' + extension_id(panel) + '/'
        uid = os.getuid()
        if not (len(sys.argv) > 1 and sys.argv[1] == origin and os.geteuid() == uid
                and os.getgid() == os.getegid() == 60000 + uid):
            raise ValueError('请从受保护的 Clash Chromium 进入代理面板')
        size, = struct.unpack('=I', source.read(4))
        if size > MAX_MESSAGE:
            raise ValueError('代理面板请求超过大小限制')
        message = json.loads(source.read(size))
        if isinstance(message, dict) and message.get('action') in ('list', 'select'):
            status = gateway_control('status')
            if not status.get('ok'):
                raise ValueError(status['error'])
            if status.get('managed') is True:
                os.environ['CFC_REQUIRE_MANAGED'] = '1'
        result = dispatch(message)
    except (OSError, http.client.HTTPException):
        result = dict(ok=False, error='无法连接 Clash，请确认代理内核正在运行')
    except (ValueError, KeyError, TypeError, AttributeError, struct.error) as error:
        result = dict(ok=False, error=str(error))
    payload = json.dumps(result, ensure_ascii=False).encode('utf-8')
    if len(payload) > 1024 * 1024:
        payload = b'{"ok":false,"error":"Proxy group list exceeds the panel size limit"}'
    destination.write(struct.pack('=I', len(payload)) + payload)
    destination.flush()


if __name__ == '__main__':
    main()
