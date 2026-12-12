#!/usr/bin/python3
"""Run the bundled Mihomo under a gateway-owned lease and a narrow control socket."""
import contextlib
import fcntl
from functools import lru_cache
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

PORT = 17893
LEGACY_PORT = 7893
VERGE_PROFILE = 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml'
PROFILE_DIR = 'Library/Application Support/ClashChromium'
ASSETS = ('geoip.dat', 'geosite.dat', 'Country.mmdb', 'ASN.mmdb')
SUPERVISOR = pathlib.Path(__file__).resolve()
NODE_FIELDS = {
    'name', 'type', 'server', 'port', 'uuid', 'flow', 'network', 'tls', 'servername',
    'udp', 'client-fingerprint', 'reality-opts', 'packet-encoding', 'skip-cert-verify',
}
GROUP_FIELDS = {'name', 'type', 'proxies', 'url', 'interval', 'tolerance', 'lazy', 'timeout'}
MAX_JSON = 2 * 1024 * 1024


@lru_cache(maxsize=8)
def _runtime_path(uid):
    # Cache only the path object. Existence, ownership and generation remain live.
    return pathlib.Path('/var/run') / f'clash-chromium-{uid}'


def runtime(uid=None):
    return _runtime_path(os.getuid() if uid is None else uid)


def selected():
    return os.environ.get('CFC_REQUIRE_MANAGED') == '1' or runtime().is_dir()


def bundle(home):
    return home / 'Applications/Clash Chromium.app/Contents/Resources/Mihomo'


def owned_by(pid):
    try:
        return (runtime() / 'owner').read_text().strip() == str(pid)
    except OSError:
        return False


def generation():
    try:
        marker = runtime() / 'generation'
        if not 0 <= time.time() - marker.stat().st_mtime < 3:
            return None
        return marker.read_text().strip() or None
    except OSError:
        return None


def normalize(source, choices=None):
    if source.get('proxy-providers') or source.get('rule-providers'):
        raise ValueError('内置 Mihomo 暂支持本地节点和规则，当前配置含独立 provider')
    upstream = next((p.get('proxy') for p in source.get('listeners', [])
                     if p.get('port') in (LEGACY_PORT, PORT) and p.get('listen') == '127.0.0.1'), None)
    if not isinstance(upstream, str) or not upstream:
        raise ValueError('找不到现有 Clash 的受保护代理组')
    nodes = []
    for node in source.get('proxies', []):
        if node.get('type') != 'vless' or set(node) - NODE_FIELDS:
            raise ValueError('内置 Mihomo 当前支持本机已验证的 VLESS 节点字段')
        if any(not isinstance(node.get(field), str) or not node[field] for field in ('name', 'server', 'uuid')):
            raise ValueError('VLESS 节点缺少必要字段')
        if type(node.get('port')) is not int or not 1 <= node['port'] <= 65535:
            raise ValueError('VLESS 节点端口无效')
        if any(not isinstance(value, (str, bool, int)) for key, value in node.items() if key != 'reality-opts'):
            raise ValueError('VLESS 节点字段格式无效')
        reality = node.get('reality-opts', {})
        if (not isinstance(reality, dict) or set(reality) - {'public-key', 'short-id'}
                or any(not isinstance(value, str) for value in reality.values())):
            raise ValueError('当前 Reality 节点字段不受支持')
        nodes.append(node)
    groups = []
    for group in source.get('proxy-groups', []):
        if group.get('type') not in ('select', 'fallback', 'url-test', 'load-balance') or not group.get('proxies'):
            raise ValueError('内置 Mihomo 当前只支持显式列出成员的常用代理组')
        name = group.get('name')
        if (not isinstance(name, str) or name in ('', '.', '..', 'GLOBAL') or re.search(r'[/\\%\x00-\x1f]', name)
                or set(group) - GROUP_FIELDS or not isinstance(group['proxies'], list)
                or any(not isinstance(member, str) for member in group['proxies'])
                or any(not isinstance(value, (str, bool, int)) for key, value in group.items() if key != 'proxies')):
            raise ValueError('内置 Mihomo 不支持当前代理组的额外规则')
        if 'url' in group:
            endpoint = urllib.parse.urlsplit(group['url']) if isinstance(group['url'], str) else None
            if not endpoint or endpoint.scheme not in ('http', 'https') or not endpoint.hostname:
                raise ValueError('代理组健康探测必须使用有效的 HTTP 或 HTTPS 地址')
        item = dict(group, proxies=list(group['proxies']))
        choice = (choices or {}).get(item.get('name'))
        if item['type'] == 'select' and choice in item['proxies']:
            item['proxies'].remove(choice)
            item['proxies'].insert(0, choice)
        groups.append(item)
    if not nodes or not groups:
        raise ValueError('缺少可导入的节点或代理组')
    if not any(group['name'] == upstream for group in groups):
        raise ValueError('找不到受保护入口指定的代理组')
    rules = source.get('rules')
    if not isinstance(rules, list) or not rules or not all(isinstance(rule, str) for rule in rules):
        raise ValueError('缺少完整的 Clash 路由规则')
    dns = {'enable': True, 'use-hosts': False, 'use-system-hosts': False,
           'enhanced-mode': 'redir-host', 'prefer-h3': False,
           'nameserver': ['https://1.1.1.1/dns-query#GLOBAL'],
           'proxy-server-nameserver': ['https://1.1.1.1/dns-query', 'https://1.0.0.1/dns-query'],
           'default-nameserver': ['https://1.1.1.1/dns-query']}
    return {
        'mode': 'global',
        'allow-lan': False, 'bind-address': '127.0.0.1', 'mixed-port': 0,
        'log-level': 'warning', 'ipv6': source.get('ipv6') is True,
        'geo-auto-update': False, 'geodata-mode': source.get('geodata-mode') is True,
        'tun': {'enable': False, 'auto-route': False},
        'dns': dns, 'proxies': nodes, 'proxy-groups': groups, 'rules': rules,
        'listeners': [{'name': 'protected-browser', 'type': 'mixed', 'listen': '127.0.0.1',
                       'port': PORT, 'proxy': upstream, 'udp': False}],
    }


def write_private(path, value):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as handle:
            json.dump(value, handle, ensure_ascii=False)
        os.replace(name, path)
    finally:
        pathlib.Path(name).unlink(missing_ok=True)


def ensure_profile(home, choices=None):
    target = home / PROFILE_DIR / 'mihomo-profile.json'
    if target.exists():
        return
    source = home / VERGE_PROFILE
    if not source.is_file() or source.stat().st_size > MAX_JSON:
        raise ValueError('找不到可导入的 Clash 配置，请先准备本机节点配置')
    ruby = 'STDOUT.write(JSON.generate(YAML.safe_load(File.read(ARGV.fetch(0)), [Symbol], [], true)))'
    try:
        result = subprocess.run(['/usr/bin/ruby', '-ryaml', '-rjson', '-e', ruby, str(source)],
                                capture_output=True, timeout=4)
    except subprocess.TimeoutExpired as error:
        raise ValueError('导入现有 Clash 配置超时') from error
    if result.returncode or len(result.stdout) > MAX_JSON:
        raise ValueError('无法导入现有 Clash 配置')
    write_private(target, normalize(json.loads(result.stdout), choices))


def read_private(path, uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o077:
            raise ValueError('内置 Mihomo 配置必须是当前用户的私有文件')
        data = handle.read(MAX_JSON + 1)
        if len(data) > MAX_JSON:
            raise ValueError('内置 Mihomo 配置过大')
        return json.loads(data)


def remember_choice(home, group, node):
    directory = home / PROFILE_DIR
    path = directory / 'mihomo-selection.json'
    fd = os.open(directory / '.mihomo-selection.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'rb+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        choices = read_private(path, os.getuid()) if path.exists() else {}
        choices[group] = node
        write_private(path, choices)


class CoreConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=1)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Broker(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(1)

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path not in ('/configs', '/proxies'):
            return self.send_error(403)
        self.forward('GET', self.path)

    def do_PUT(self):
        match = re.fullmatch(r'/proxies/([^/?#]+)', self.path)
        try:
            length = int(self.headers.get('Content-Length', 0))
            if not 0 < length <= 4096 or self.headers.get('Transfer-Encoding') is not None:
                return self.send_error(403)
            # Clients may split headers and body across writes. Drain only a
            # small, bounded request before closing with the denial response.
            body = self.rfile.read(length)
            if not match:
                return self.send_error(403)
            if len(body) != length:
                return self.send_error(400)
            group = urllib.parse.unquote(match[1])
            value = json.loads(body)
            if set(value) != {'name'} or value['name'] not in self.server.selectors.get(group, []):
                return self.send_error(403)
        except (ValueError, TypeError, KeyError):
            return self.send_error(400)
        with self.server.route_lock:
            self.server.marker.unlink(missing_ok=True)
            self.forward('PUT', '/proxies/' + urllib.parse.quote(group, safe=''), json.dumps(value))

    def forward(self, method, path, body=None):
        conn = CoreConnection(self.server.core_socket)
        try:
            conn.request(method, path, body, {'Content-Type': 'application/json'})
            response = conn.getresponse()
            data = response.read(MAX_JSON + 1)
            if len(data) > MAX_JSON:
                return self.send_error(502)
            if path == '/configs' and response.status == 200:
                config = json.loads(data)
                data = json.dumps({'tun': config['tun'], 'mode': config['mode']}).encode()
            self.send_response(response.status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            with contextlib.suppress(OSError):
                self.send_error(502)
        finally:
            conn.close()


def gateway_identity(pid, uid):
    result = subprocess.run(['/bin/ps', '-ww', '-p', str(pid), '-o', 'uid=,lstart=,args='],
                            capture_output=True, text=True, timeout=2)
    line = result.stdout.strip()
    if not line.startswith(str(uid) + ' ') or str(SUPERVISOR.with_name('guard.py')) not in line:
        return ''
    return line


def assert_port_available():
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(('127.0.0.1', PORT))
        except OSError:
            raise ValueError(f'内置 Mihomo 专用端口 {PORT} 已占用') from None


def filter_signature(uid):
    def pf(*args):
        result = subprocess.run(['/sbin/pfctl', *args], capture_output=True, text=True, timeout=2)
        if result.returncode:
            raise ValueError('无法确认系统防火墙状态')
        return result.stdout

    if 'Status: Enabled' not in pf('-s', 'info'):
        raise ValueError('系统防火墙已关闭')
    parent = pf('-sr')
    rules = pf('-a', f'com.apple/clashforclaude-{uid}', '-sr')
    if 'anchor "com.apple/*"' not in parent or not rules.strip():
        raise ValueError('应用防火墙规则不可用')
    return parent, rules


def owns_listener(pid):
    result = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-p', str(pid),
                             f'-iTCP@127.0.0.1:{PORT}', '-sTCP:LISTEN', '-Fp'],
                            capture_output=True, text=True, timeout=2)
    return result.returncode == 0 and f'p{pid}' in result.stdout.splitlines()


def route_signature(path, entry):
    conn = CoreConnection(path)
    try:
        conn.request('GET', '/proxies')
        response = conn.getresponse()
        payload = response.read(MAX_JSON + 1)
        if response.status != 200 or len(payload) > MAX_JSON:
            raise ValueError('无法确认代理路径')
        proxies = json.loads(payload)['proxies']
    finally:
        conn.close()
    if proxies['GLOBAL']['now'] != entry:
        raise ValueError('GLOBAL 当前项与专用入口不一致')
    visited = []
    name = entry
    while name not in visited and len(visited) < 32:
        visited.append(name)
        value = proxies[name]
        kind = str(value.get('type', '')).lower()
        if kind == 'vless':
            return hashlib.sha256(json.dumps(visited).encode()).hexdigest()
        if kind not in ('selector', 'fallback', 'urltest') or value.get('now') not in value.get('all', []):
            break
        name = value['now']
    raise ValueError('GLOBAL 代理没有唯一可核验的当前路径')


def publish_generation(marker, epoch):
    if marker.exists() and marker.read_text() == epoch:
        os.utime(marker)
        return
    next_marker = marker.with_name('generation.next')
    next_marker.write_text(epoch, encoding='utf-8')
    next_marker.chmod(0o644)
    next_marker.replace(marker)


def stop_process(process):
    if process and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def supervise(uid, owner):
    account = pwd.getpwuid(uid)
    identity = gateway_identity(owner, uid)
    if os.geteuid() != 0 or not identity:
        raise ValueError('内置 Mihomo 需要由受信任的网关启动')
    assert_port_available()
    expected_filter = filter_signature(uid)
    home = pathlib.Path(account.pw_dir)
    profile = home / PROFILE_DIR / 'mihomo-profile.json'
    choices = None
    with contextlib.suppress(FileNotFoundError):
        choices = read_private(home / PROFILE_DIR / 'mihomo-selection.json', uid)
    config = normalize(read_private(profile, uid), choices if isinstance(choices, dict) else None)
    location = runtime(uid)
    os.umask(0o077)
    location.mkdir(mode=0o755)
    location.chmod(0o755)
    broker = None
    thread = None
    core = None
    stopped = False

    def stop(_sig, _frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        (location / 'owner').write_text(str(owner), encoding='utf-8')
        (location / 'owner').chmod(0o644)
        private = location / 'private'
        private.mkdir(mode=0o700)
        sock = private / 'core.sock'
        config['external-controller-unix'] = str(sock)
        config['proxy-groups'].append({'name': 'GLOBAL', 'type': 'select',
                                       'proxies': [config['listeners'][0]['proxy']]})
        config_path = private / 'config.json'
        write_private(config_path, config)
        (location / 'listeners.json').write_text(json.dumps(config['listeners']), encoding='utf-8')
        (location / 'listeners.json').chmod(0o644)
        for asset in ASSETS:
            shutil.copyfile(bundle(home) / asset, private / asset)
        nobody = pwd.getpwnam('nobody')
        for item in (*private.iterdir(), private):
            os.chown(item, nobody.pw_uid, nobody.pw_gid)
        broker = socketserver.ThreadingUnixStreamServer(str(location / 'control.sock'), Broker)
        broker.daemon_threads = True
        broker.core_socket = sock
        marker = location / 'generation'
        broker.marker = marker
        broker.route_lock = threading.Lock()
        broker.selectors = {group['name']: group['proxies'] for group in config['proxy-groups']
                            if group['type'] == 'select' and group['name'] != 'GLOBAL'}
        os.chown(location / 'control.sock', uid, -1)
        thread = threading.Thread(target=broker.serve_forever, daemon=True)
        thread.start()
        executable = location / 'mihomo'
        shutil.copyfile(bundle(home) / 'mihomo', executable)
        executable.chmod(0o555)
        commands = [str(executable), '-d', str(private), '-f', str(config_path)]
        status = location / 'filter-error'
        while not stopped and gateway_identity(owner, uid) == identity:
            try:
                allowed = filter_signature(uid) == expected_filter
            except (OSError, ValueError, subprocess.TimeoutExpired):
                allowed = False
            if not allowed:
                marker.unlink(missing_ok=True)
                status.touch(mode=0o644)
                stop_process(core)
                core = None
                time.sleep(0.5)
                continue
            status.unlink(missing_ok=True)
            if core is None or core.poll() is not None:
                marker.unlink(missing_ok=True)
                sock.unlink(missing_ok=True)
                try:
                    assert_port_available()
                except ValueError:
                    time.sleep(1)
                    continue
                core = subprocess.Popen(commands, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        user=nobody.pw_uid, group=nobody.pw_gid, extra_groups=[],
                                        cwd=private, env={'HOME': str(private), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'})
                time.sleep(1)
            with broker.route_lock:
                try:
                    if not owns_listener(core.pid):
                        raise ValueError('专用端口不属于内置 Mihomo')
                    path = route_signature(sock, config['listeners'][0]['proxy'])
                    publish_generation(marker, f'{core.pid}:{path}')
                except (OSError, KeyError, TypeError, ValueError, http.client.HTTPException,
                        subprocess.TimeoutExpired):
                    marker.unlink(missing_ok=True)
            time.sleep(0.4)
    finally:
        (location / 'generation').unlink(missing_ok=True)
        stop_process(core)
        if broker:
            if thread:
                broker.shutdown()
            broker.server_close()
        shutil.rmtree(location)


def start_for_gateway(uid, owner):
    if not gateway_identity(owner, uid):
        raise ValueError('无法确认浏览器网关进程')
    location = runtime(uid)
    if location.exists():
        raise ValueError('上次内置 Mihomo 正在收尾，请稍后重试')
    home = pathlib.Path(pwd.getpwuid(uid).pw_dir)
    if not (bundle(home) / 'mihomo').is_file():
        raise ValueError('找不到内置 Mihomo，请重新安装完整的 Clash Chromium')
    assert_port_available()
    proc = subprocess.Popen(['/usr/bin/python3', '-I', str(SUPERVISOR), str(uid), str(owner)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    deadline = time.monotonic() + 12
    while proc.poll() is None and time.monotonic() < deadline:
        conn = CoreConnection(location / 'control.sock')
        try:
            conn.request('GET', '/configs')
            response = conn.getresponse()
            if response.status == 200:
                state = json.loads(response.read())
                if ((location / 'generation').is_file() and state.get('mode') == 'global'
                        and state['tun'].get('enable') is False):
                    return
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(0.2)
    stop_process(proc)
    raise ValueError('内置 Mihomo 启动失败，受保护应用保持断网。请检查代理配置、端口和防火墙')


if __name__ == '__main__':
    supervise(int(sys.argv[1]), int(sys.argv[2]))
