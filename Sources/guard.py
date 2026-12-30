#!/usr/bin/python3
"""Local-only fail-closed gateway. Never opens a destination socket itself."""
import asyncio
import contextlib
from contextvars import ContextVar
import ctypes
import fcntl
from functools import lru_cache
import http.client
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import pathlib
import re
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple
if __name__ == '__main__':
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import resident
import failover
import relay
import handoff
import vpn_check
import leak_monitor
from claude_binding import Binding
import claude_runtime
import desktop_update
import update_checks
import santa_policy
import setup_checks
import firewall_watch
from native_status import native
import managed_mihomo
from health_probe import HealthProbe, ProxyFailure, rpc_timeout

HOME = pathlib.Path.home()
SUPPORT = HOME / 'Library/Application Support/ClashForClaude'
CLASH_CONFIG = HOME / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml'
UPSTREAM_PORT = 7893
APP_SCOPE = 'app-only'
PANEL_SOCKET_NAME = 'proxy-panel.sock'
CHROME = pathlib.Path('/Applications/Google Chrome.app/Contents/MacOS/Google Chrome')
PROFILE = HOME / 'Library/Application Support/ClashChrome/Profile'
APP_LABELS = {'claude': 'Claude', 'chrome': 'Clash Chrome', 'chromium': 'Clash Chromium'}
TUN_LEASE = 2.0
PROXY_LEASE = 9.0
ENTRY_PROBE_TIMEOUT = 2.0
PROBE_CYCLE_BUDGET = 2 * (ENTRY_PROBE_TIMEOUT + rpc_timeout(UPSTREAM_PORT)) + 1
MANAGED_PROBE_CYCLE_BUDGET = 2 * (ENTRY_PROBE_TIMEOUT + rpc_timeout(managed_mihomo.PORT)) + 1
PROXY_EXPIRED = '代理健康检测已过期 · 网关已阻断'
RECOVERY_WAIT = 120.0
MAX_PENDING = 128
logger = logging.getLogger('cfc.gateway')


def chromium_paths(home):
    return (home / 'Applications/Clash Chromium.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium',
            home / 'Library/Application Support/ClashChromium/Profile')


def error_kind(error):
    errno = getattr(error, 'errno', None)
    return type(error).__name__ if errno is None else f'{type(error).__name__} errno={errno}'


# asyncio.to_thread copies the context, so a retry's remaining budget cannot
# change the timeout of other probes, failover actions or concurrent clients.
_read_deadline = ContextVar('read_deadline', default=None)
_retry_notice = ContextVar('retry_notice', default=None)


def read_timeout(normal):
    deadline = _read_deadline.get()
    if deadline is None:
        return normal
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('原检测预算已用尽')
    return remaining


async def retry_read(deadline, function, *args):
    notice = _retry_notice.get()
    if notice:
        notice()
    token = _read_deadline.set(deadline)
    try:
        read_timeout(0)
        result = await asyncio.to_thread(function, *args)
        read_timeout(0)
        return result
    finally:
        _read_deadline.reset(token)


class UnixController(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=read_timeout(0.35))
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def clash_controller_path():
    if managed_mihomo.selected():
        return managed_mihomo.runtime() / 'control.sock'
    candidates = [pathlib.Path('/var/run/clash-verge-service/users') / str(os.getuid()) / 'verge-mihomo.sock',
                  pathlib.Path(tempfile.gettempdir()) / 'verge-mihomo.sock']
    path = next((p for p in candidates if p.exists()), None)
    if path is None:
        raise ValueError('无法连接 Clash 控制器')
    return path


def tun_configuration(config):
    tun = config.get('tun', {})
    if not isinstance(tun, dict) or tun.get('enable') is not True:
        raise ValueError('Clash 未启用 TUN')
    device = tun.get('device', '')
    if not isinstance(device, str) or not re.fullmatch(r'utun[0-9]+', device):
        raise ValueError('无法确认 Clash TUN 设备')
    if tun.get('auto-route') is not True:
        raise ValueError('TUN 自动路由未启用')
    return device, tun


def validate_tun_device(device, tun, interface, route):
    flags = re.search(r'^' + re.escape(device) + r': flags=[^<]*<([^>]+)>', interface)
    if not flags or not {'UP', 'RUNNING'} <= set(flags.group(1).split(',')):
        raise ValueError('TUN 设备未就绪')
    addresses = tun.get('inet4-address', []) + tun.get('inet6-address', [])
    if not addresses or not any(re.search(r'\binet6?\s+' + re.escape(a.split('/')[0]) + r'(?:\s|%)', interface)
                                for a in addresses if isinstance(a, str)):
        raise ValueError('TUN 设备地址不匹配')
    validate_tun_route(device, route)


def validate_tun_route(device, route):
    if not re.search(r'^\s*interface:\s*' + re.escape(device) + r'\s*$', route, re.MULTILINE):
        raise ValueError('TUN 路由未生效')


_native_route = getattr(native.lib, 'cm_tun_route', None) if native is not None else None
if _native_route is not None:
    _native_route.argtypes = (ctypes.c_char_p, ctypes.c_int)
    _native_route.restype = ctypes.c_int


def check_kernel_route(device):
    status = _native_route(device.encode('ascii'), max(1, int(read_timeout(.30) * 1000)))
    if status == -2:
        raise TimeoutError('内核路由读取超时')
    if status == 0:
        raise ValueError('TUN 路由未生效')
    if status != 1:
        raise ValueError('无法读取 TUN 实际路由')


def inspect_tun():
    # Query the running Verge engine, never the private proxy (which has no TUN).
    connection = UnixController(clash_controller_path())
    try:
        connection.request('GET', '/configs')
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError('无法读取 Clash TUN 运行状态')
        payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError('Clash TUN 状态响应异常')
        configuration = json.loads(payload)
        if managed_mihomo.selected():
            if ((managed_mihomo.runtime() / 'filter-error').exists() or not managed_mihomo.generation()
                    or configuration.get('mode') != 'global' or configuration.get('tun', {}).get('enable') is not False):
                raise ValueError('应用防火墙或内置 GLOBAL 代理未通过确认')
            return APP_SCOPE
        device, tun = tun_configuration(configuration)
    finally:
        connection.close()
    if native is not None:
        native.check_interface(device, tun)
        if _native_route is not None:
            check_kernel_route(device)
            return device
    else:
        interface = subprocess.run(['/sbin/ifconfig', device], capture_output=True, text=True, timeout=read_timeout(0.3))
        if interface.returncode:
            raise ValueError(f'无法读取 TUN 设备状态（ifconfig exit={interface.returncode}）')
    route = subprocess.run(['/sbin/route', '-n', 'get', '1.1.1.1'], capture_output=True, text=True, timeout=read_timeout(0.3))
    if route.returncode:
        raise ValueError(f'无法读取 TUN 实际路由（route exit={route.returncode}）')
    if native is None:
        validate_tun_device(device, tun, interface.stdout, route.stdout)
    else:
        validate_tun_route(device, route.stdout)
    return device


async def _read_tun(deadline):
    try:
        return await asyncio.to_thread(inspect_tun)
    except (socket.timeout, TimeoutError, subprocess.TimeoutExpired) as error:
        # Retry only a timed-out read. The outer deadline and independent TUN
        # lease still apply. A disabled interface, wrong route, etc. never retry.
        source = error.cmd[0] if isinstance(error, subprocess.TimeoutExpired) else (str(error) if str(error) == '内核路由读取超时' else 'Clash controller')
        logger.info('TUN 查询超时 · source=%s · 在原 1.1 秒预算内复查一次', source)
        device = await retry_read(deadline, inspect_tun)
        logger.info('TUN 复查成功 · device=%s', device)
        return device


async def tun_probe():
    try:
        deadline = time.monotonic() + 1.1
        device = await asyncio.wait_for(_read_tun(deadline), 1.1)
        if time.monotonic() >= deadline:
            raise asyncio.TimeoutError()
        reason = '应用级防火墙与 GLOBAL 代理已启用' if device == APP_SCOPE else 'TUN 已启用 · ' + device
        return True, device, reason
    except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException,
            subprocess.TimeoutExpired, asyncio.TimeoutError) as e:
        reason = str(e) if isinstance(e, ValueError) else f'无法确认 Clash TUN 状态（{error_kind(e)}）'
        return False, '', reason + ' · 受保护应用已断网'


def emit(kind, **values):
    line = json.dumps(dict(event=kind, **values), ensure_ascii=False)
    if '--service' in sys.argv:
        resident.publish((line + '\n').encode())
    else:
        print(line, flush=True)


def validate_entry(listeners, proxies, port=UPSTREAM_PORT):
    matches = [p for p in listeners if p.get('port') == port]
    if len(matches) != 1:
        raise ValueError(f'未找到唯一的代理专用入口 {port}')
    entry = matches[0]
    if entry.get('type') != 'mixed' or entry.get('listen') != '127.0.0.1' or not entry.get('proxy'):
        raise ValueError('专用入口未固定到本地代理组')
    allowed = {'vless', 'vmess', 'shadowsocks', 'shadowsocksr', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'ssh', 'socks5', 'http'}
    groups = {'selector', 'fallback', 'urltest', 'loadbalance'}
    visiting, verified = set(), set()
    stack = [(entry['proxy'], False)]
    while stack:
        name, complete = stack.pop()
        if not isinstance(name, str):
            raise ValueError('代理成员无效')
        if complete:
            visiting.remove(name)
            verified.add(name)
            continue
        if name in verified:
            continue
        if name in visiting or name.upper() in {'DIRECT', 'GLOBAL', 'PASS', 'COMPATIBLE', 'REJECT', 'REJECT-DROP'}:
            raise ValueError('专用入口含直连或循环路径')
        node = proxies.get(name)
        if not isinstance(node, dict):
            raise ValueError('无法确认专用入口代理路径')
        kind = str(node.get('type', '')).lower()
        if kind in groups:
            members = node.get('all')
            if not isinstance(members, list) or not members or node.get('now') not in members:
                raise ValueError('代理组状态不完整')
        elif kind not in allowed:
            raise ValueError('专用入口包含未知或非代理节点类型')
        else:
            members = ()
        visiting.add(name)
        stack.append((name, True))
        stack.extend((member, False) for member in reversed(members))
        dialer = node.get('dialer-proxy')
        if dialer is not None and not isinstance(dialer, str):
            raise ValueError('上游代理无效')
        if dialer:
            stack.append((dialer, False))


LISTENER_LIMIT = 2 * 1024 * 1024  # Same limit as the native VPN preflight.
LISTENER_CHANGED = '检测期间 Clash 专用入口配置发生变化'


def listener_stamp(info):
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= LISTENER_LIMIT:
        raise ValueError('Clash 专用入口配置文件类型或大小异常')
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def listener_bytes(path):
    # An atomic replacement can leave the open descriptor pointing at the old
    # inode. Only accept a concurrent rewrite after a stable, byte-identical read.
    previous = None
    for _ in range(2):
        stamp = listener_stamp(path.stat())
        with path.open('rb') as source:
            data = source.read(LISTENER_LIMIT + 1)
            current = listener_stamp(os.fstat(source.fileno()))
        if len(data) != stamp[2] or (previous is not None and data != previous):
            break
        if stamp == current == listener_stamp(path.stat()):
            return data, stamp
        previous = data
    raise ValueError(LISTENER_CHANGED)


@lru_cache(maxsize=8)
def listener_json(path, managed, digest):
    # Never retain the complete profile (including secrets) in an LRU key/value.
    # Parse the exact bytes we hashed, not a second YAML open by a subprocess.
    data, _ = listener_bytes(path)
    if hashlib.sha256(data).digest() != digest:
        raise ValueError(LISTENER_CHANGED)
    if not managed:
        ruby = ('require "yaml"; require "json"; '
                'c=YAML.load(STDIN.read); STDOUT.write(JSON.generate(c["listeners"] || []))')
        p = subprocess.run(['/usr/bin/ruby', '--disable-gems', '-e', ruby], input=data,
                           capture_output=True, timeout=1)
        if p.returncode:
            raise ValueError('无法读取 Clash 专用入口')
        data = p.stdout
    entries = json.loads(data)
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise ValueError('Clash 专用入口配置格式无效')
    return json.dumps([{key: entry.get(key) for key in ('port', 'listen', 'type', 'proxy')}
                       for entry in entries])


def listener_snapshot(managed, *, pinned=False):
    path = managed_mihomo.runtime() / 'listeners.json' if managed else CLASH_CONFIG
    data, stamp = listener_bytes(path)
    digest = hashlib.sha256(data).digest()
    # A pinned path uses both hashed node identities and listener metadata.
    # Extract them from exactly the same verified bytes in one subprocess.
    if pinned and not managed:
        _, raw = failover.profile(path, digest)
    else:
        raw = listener_json(path, managed, digest)
    entries = json.loads(raw)
    return path, stamp, digest, entries


def verify_snapshot(path, stamp, digest, managed):
    if managed_mihomo.selected() != managed:
        raise ValueError('检测期间代理内核发生变化')
    if listener_stamp(path.stat()) == stamp:
        return stamp
    data, current = listener_bytes(path)
    if hashlib.sha256(data).digest() != digest:
        raise ValueError(LISTENER_CHANGED)
    return current


def entry_listeners():
    managed = managed_mihomo.selected()
    path, stamp, digest, entries = listener_snapshot(managed)
    verify_snapshot(path, stamp, digest, managed)
    return entries


def clash_proxies():
    connection = UnixController(clash_controller_path())
    try:
        connection.request('GET', '/proxies')
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError('无法确认运行中的代理路径')
        payload = response.read(1048577)
        if len(payload) > 1048576:
            raise ValueError('代理路径响应过大')
        return json.loads(payload)['proxies']
    finally:
        connection.close()


def live_route(listeners, port, proxies=None):
    if proxies is None:
        proxies = clash_proxies()
    validate_entry(listeners, proxies, port)
    pending = [next(item['proxy'] for item in listeners if item.get('port') == port)]
    route = {}
    while pending:
        name = pending.pop()
        if name in route:
            continue
        node = proxies[name]
        kind = str(node.get('type', '')).lower()
        # Inline node definitions are covered by the full profile digest.
        # External providers can update independently of that profile.
        attributes = {key: node.get(key) for key in (
            'provider-name', 'dialer-proxy', 'interface', 'routing-mark', 'server', 'port', 'network')}
        if node.get('provider-name'):
            attributes['id'] = node.get('id')
        if node.get('dialer-proxy'):
            pending.append(node['dialer-proxy'])
        if kind in {'selector', 'fallback', 'urltest', 'loadbalance'}:
            attributes['now'] = node['now']
            pending.append(node['now'])
            if kind == 'loadbalance':
                attributes['all'] = node['all']
                pending.extend(node['all'])
        route[name] = (kind, attributes)
    return route


def inspect_entry(pin=None, *, enroll=False, maintenance_check=None):
    managed = managed_mihomo.selected()
    port = managed_mihomo.PORT if managed else UPSTREAM_PORT
    observe = pin is not None or enroll
    path, stamp, digest, listeners = listener_snapshot(managed, pinned=observe)
    if observe and managed:
        raise ValueError('内置代理不使用外部自动切换组')
    proxies = clash_proxies() if observe else None
    route = live_route(listeners, port, proxies) if observe else live_route(listeners, port)
    if observe:
        group = next(i['proxy'] for i in listeners if i.get('port') == port)
        view = failover.describe(group, proxies, path, digest, pin)
        if maintenance_check is not None:
            # Check ownership on the same controller graph as the pinned selection.
            maintenance_check(view, proxies, listeners)
    current = verify_snapshot(path, stamp, digest, managed)
    if current != stamp:
        if maintenance_check is not None:
            raise ValueError('复查期间配置重写，暂不切换')
        # The first controller read may have preceded a reload. Revalidate once
        # within the original deadline. Never retry a bad or different route.
        if live_route(listeners, port) != route:
            raise ValueError('配置重写期间实际代理路径发生变化')
        if verify_snapshot(path, current, digest, managed) != current:
            raise ValueError('检测期间 Clash 专用入口配置持续重写，无法确认路径')
    identity = json.dumps((port, route), ensure_ascii=False, sort_keys=True).encode()
    key = hashlib.sha256(digest + identity).hexdigest()
    return (key, view) if observe else key


async def entry_probe(pin=None):
    try:
        deadline = time.monotonic() + ENTRY_PROBE_TIMEOUT
        async def read():
            args = (pin,) if pin else ()
            try:
                return await asyncio.to_thread(inspect_entry, *args)
            except (TimeoutError, socket.timeout):
                logger.info('专用入口控制器读取超时 · 在原时限内复查一次')
                return await retry_read(deadline, inspect_entry, *args)
        result = await asyncio.wait_for(read(), ENTRY_PROBE_TIMEOUT)
        if time.monotonic() >= deadline:
            raise asyncio.TimeoutError()
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException,
            subprocess.TimeoutExpired, asyncio.TimeoutError) as e:
        detail = str(e) if isinstance(e, ValueError) else error_kind(e)
        return ProxyFailure('Clash 专用代理路径校验失败', detail)


class AuditPause(NamedTuple):
    event: asyncio.Event
    deadline: float
    timer: asyncio.TimerHandle
    checked: float
    label: str = "系统 ps"


class Gate:
    def __init__(self, upstream_port, require_tun=False, require_vpn=False):
        self.upstream_port = upstream_port
        self.server = None
        self.ready = False
        self.manual = False
        self.last_success = 0.0
        self.probe_deadline = 0.0
        self.generation = 0
        self.connections = set()
        self.worker = relay.transfer
        self.pending = set()
        self.available = None
        self.closed = False
        self.upload = 0
        self.download = 0
        self.last_reason = '启动时默认阻断'
        self.require_tun = require_tun
        self.tun_ok = False
        self.tun_checked = 0.0
        self.tun_device = ''
        self.tun_reason = '等待确认 Clash TUN 状态'
        self.require_vpn = require_vpn
        self.vpn_ok = False
        self.vpn_checked = 0.0
        self.vpn_reason = '等待 VPN 必检'
        self.backend_current = None
        self.before_connect = None
        self.audit_pause = None
        self.read_pauses = {}

    def pause_reason(self):
        if self.audit_pause:
            return self.audit_pause.label + ' 复核中 · 已暂停转发'
        if self.read_pauses:
            return '、'.join(self.read_pauses.values()) + ' 复核中 · 已暂停转发'
        return self.last_reason

    @contextlib.contextmanager
    def read_scope(self, label):
        # A timeout freezes both directions on this gate only. Overlapping
        # checks each own a latch. Neither resumption nor cancellation renews
        # a lease, and an old task can never release a newer task's latch.
        generation = self.generation
        event = asyncio.Event()
        def pause():
            if generation == self.generation and self.ready:
                self.read_pauses[event] = label
                if self.available:
                    self.available.clear()
                logger.info('%s 查询超时 · 暂停双向转发，保留连接', label)
        token = _retry_notice.set(pause)
        try:
            yield
        except BaseException:
            if event in self.read_pauses:
                self.block(label + ' 复核中断 · 保持阻断')
            raise
        finally:
            _retry_notice.reset(token)
            if self.read_pauses.pop(event, None):
                event.set()
                if self.permitted():
                    if self.available:
                        self.available.set()
                    logger.info('%s 复核通过 · 原连接继续转发', label)

    async def wait_for_checks(self, generation):
        while generation == self.generation:
            if self.audit_pause:
                await self.audit_pause.event.wait()
            elif self.read_pauses:
                await next(iter(self.read_pauses)).wait()
            else:
                return self.permitted()
        return False

    def tun_current(self):
        return not self.require_tun or (self.tun_ok and time.monotonic() - self.tun_checked < TUN_LEASE)

    def vpn_current(self):
        return not self.require_vpn or (self.vpn_ok and time.monotonic() - self.vpn_checked < vpn_check.LEASE)

    def exit_unavailable(self, reason, detail=''):
        # No old valid result, no active connections and no in-flight grace:
        # we are already closed. Repeated unknowns need fresh transport, not
        # a fresh subprocess. A real revocation still fences every old probe.
        transitioned = self.ready or self.vpn_ok or self.connections or self.probe_deadline
        self.vpn_ok = False
        self.vpn_reason = reason
        if transitioned:
            self.block(reason, detail)
        elif not self.manual and self.last_reason != reason:
            self.last_reason = reason
            logger.info('网关保持阻断 · %s · %s', reason, detail)

    def update_vpn(self, report):
        temporary = vpn_check.retryable(report)
        if temporary and self.vpn_current():
            # A temporary lookup failure never refreshes the successful lease.
            remaining = max(0, vpn_check.LEASE - (time.monotonic() - self.vpn_checked))
            self.vpn_reason = f'出口查询暂时不可用 · 沿用上次验证（剩余 {remaining:.0f} 秒）'
            if self.ready:
                self.last_reason = self.vpn_reason + ' · 正在重试'
            logger.info('%s · 原有效期不续期', self.vpn_reason)
            return
        if temporary:
            self.exit_unavailable(report.get('reason', '无法确认出口 · 保持阻断'))
            return
        self.vpn_ok = report.get('ok') is True
        if self.vpn_ok:
            self.vpn_checked = time.monotonic()
        self.vpn_reason = report.get('reason', 'VPN 检测无有效结果')
        if not self.vpn_ok:
            checks = report.get('checks')
            failed = [f"{item.get('title', '')}：{item.get('detail', '')}"
                      for item in checks if isinstance(item, dict) and item.get('ok') is False
                      ] if isinstance(checks, list) else []
            self.block(self.vpn_reason, '；'.join(failed))

    def update_tun(self, ok, device, reason):
        if self.require_tun and self.ready and not self.tun_current():
            self.block('TUN 状态检测超时 · 受保护应用已断网')
        self.tun_ok = ok
        self.tun_device = device
        self.tun_reason = reason
        self.tun_checked = time.monotonic()
        if not ok:
            self.block(reason)

    async def start(self, port=0):
        self.available = asyncio.Event()
        self.closed = False
        self.server = await asyncio.start_server(self.accept, '127.0.0.1', port, limit=65536)
        return self.server.sockets[0].getsockname()[1]

    def proxy_current(self):
        return time.monotonic() < max(self.last_success + PROXY_LEASE, self.probe_deadline)

    def permitted(self):
        return self.audit_pause is None and not self.read_pauses and self.checks_current()

    def checks_current(self):
        return (self.ready and not self.manual and self.proxy_current()
                and self.tun_current() and self.vpn_current()
                and (self.backend_current is None or self.backend_current()))

    def end_audit_pause(self):
        if self.audit_pause is not None:
            pause = self.audit_pause
            self.audit_pause = None
            pause.timer.cancel()
            pause.event.set()
            if self.available and self.permitted():
                self.available.set()

    def block(self, reason, detail=''):
        changed = self.ready or reason != self.last_reason
        self.ready = False
        self.probe_deadline = 0.0
        self.generation += 1
        self.end_audit_pause()
        for event in self.read_pauses:
            event.set()
        self.read_pauses.clear()
        self.last_reason = reason
        if self.available:
            self.available.clear()
        for writer in tuple(self.connections):
            writer.close()
        if changed:
            logger.info('网关阻断 · %s%s', reason, f' · {detail}' if detail else '')

    def healthy(self):
        was_ready = self.ready
        self.last_success = time.monotonic()
        if not self.manual and self.tun_current() and self.vpn_current():
            self.ready = True
            self.last_reason = ('应用防火墙、代理与出口检查均通过 · 应用可联网' if self.tun_device == APP_SCOPE else
                                'TUN、代理与 VPN 必检均通过 · 应用可联网' if self.require_vpn else
                                ('TUN 与代理均正常 · 应用可联网' if self.require_tun else '代理正常 · 应用可联网'))
            if self.vpn_reason.startswith('出口查询暂时不可用'):
                self.last_reason = self.vpn_reason + ' · 正在重试'
            if self.available:
                self.available.set()
            if not was_ready:
                logger.info('网关自动恢复 · %s', self.last_reason)

    async def wait_until_permitted(self, reader, writer):
        # Keep the local proxy endpoint usable while offline. No upstream socket
        # exists here, and unread requests remain in StreamReader's bounded
        # buffer. A healthy gateway can resume these requests on the same TCP
        # connection instead of depending on an application's proxy retry logic.
        deadline = time.monotonic() + RECOVERY_WAIT
        while not self.closed and not writer.is_closing() and reader.exception() is None:
            if self.permitted():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.available.clear()
            try:
                await asyncio.wait_for(self.available.wait(), min(1.0, remaining))
            except asyncio.TimeoutError:
                pass
        return False

    async def accept(self, reader, writer):
        upstream = None
        try:
            if self.closed or len(self.pending) >= MAX_PENDING:
                return
            self.pending.add(writer)
            if not await self.wait_until_permitted(reader, writer):
                return
            # A fallback can change between periodic samples. Never open a new
            # upstream for a route which has not passed its own admission checks.
            if self.before_connect and not await self.before_connect():
                return
            if writer.is_closing() or reader.exception() is not None:
                return
            self.pending.discard(writer)
            self.connections.add(writer)
            generation = self.generation
            worker = self.worker
            # Fixed loopback upstream only. There is deliberately no target parsing or DNS.
            try:
                remote, upstream = await asyncio.wait_for(
                    asyncio.open_connection('127.0.0.1', self.upstream_port), 2)
            except (OSError, asyncio.TimeoutError) as e:
                self.block('代理连接失败 · 已断开受保护应用', error_kind(e))
                return
            self.connections.add(upstream)
            if not await self.wait_for_checks(generation):
                return

            async def pump(src, dst, direction):
                async def forward(data):
                    # Do not forward a byte in either direction while rechecking.
                    if not await self.wait_for_checks(generation):
                        return False
                    if not data:
                        if dst.can_write_eof():
                            dst.write_eof()
                            await dst.drain()
                        return False
                    if direction == 'upload':
                        self.upload += len(data)
                    else:
                        self.download += len(data)
                    dst.write(data)
                    await dst.drain()
                    return True
                await worker(src.read, forward)

            tasks = [asyncio.create_task(pump(reader, upstream, 'upload')),
                     asyncio.create_task(pump(remote, writer, 'download'))]
            try:
                # EOF in one direction may precede a response in the other (HTTP half-close).
                await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except (OSError, asyncio.TimeoutError):
            # Browser cancellations/resets are normal. The health monitor decides
            # upstream liveness; a cancelled tab must not disconnect every tab.
            pass
        finally:
            self.pending.discard(writer)
            for w in (writer, upstream):
                if w:
                    self.connections.discard(w)
                    w.close()
                    with contextlib.suppress(OSError):
                        await w.wait_closed()

    async def close(self):
        self.closed = True
        self.block('网关已关闭')
        for writer in tuple(self.pending):
            writer.close()
        if self.available:
            self.available.set()
        if self.server:
            self.server.close()
            await self.server.wait_closed()


def claude_binary():
    if os.path.lexists(SUPPORT / 'DesktopUpdates/current'):
        if not santa_policy.configured(os.getuid()):
            raise ValueError('受管 Claude Desktop 需要 Santa 启动保护')
        return None
    for app in [pathlib.Path('/Applications/Claude.app'), HOME / 'Applications/Claude.app',
                HOME / 'Downloads/Claude.app']:
        binary = app / 'Contents/MacOS/Claude'
        if claude_runtime.restricted(app, os.getuid()) or binary.is_file():
            return binary
    raise ValueError('未找到 Claude.app，请安装到「应用程序」或保留在「下载」中')


def running_targets():
    output = subprocess.check_output(['/bin/ps', '-axo', 'pid=,comm='], text=True)
    chromium, _ = chromium_paths(HOME)
    result = {target: [] for target in APP_LABELS}
    for line in output.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        pid, command = parts
        if '/Claude.app/Contents/' in command:
            result['claude'].append(int(pid))
        if command == str(chromium):
            result['chromium'].append(int(pid))
    # Chrome must use the existing dedicated profile; ordinary Chrome is unaffected.
    # Arguments are read locally solely to match the profile and never logged.
    output = subprocess.check_output(['/bin/ps', '-axo', 'pid=,args='], text=True)
    for line in output.splitlines():
        if '--user-data-dir=' + str(PROFILE) in line and 'Google Chrome' in line:
            result['chrome'].append(int(line.strip().split(None, 1)[0]))
    return result


def protected_instances():
    """Recover only main processes already running under our exact identity."""
    uid = os.getuid()
    gid = 60000 + uid
    claude_paths = {str(app / 'Contents/MacOS/Claude') for app in (
        pathlib.Path('/Applications/Claude.app'), HOME / 'Applications/Claude.app', HOME / 'Downloads/Claude.app')}
    chromium, chromium_profile = chromium_paths(HOME)
    claude_paths.add(str(santa_policy.root(uid) / santa_policy.MAIN))
    targets = {path: 'claude' for path in claude_paths}
    targets.update({str(CHROME): 'chrome', str(chromium): 'chromium'})
    browser_profiles = {'chrome': PROFILE, 'chromium': chromium_profile}
    rows = subprocess.check_output(['/bin/ps', '-axo', 'pid=,uid=,ruid=,gid=,rgid=,comm='], text=True)
    found = {}
    for line in rows.splitlines():
        parts = line.strip().split(None, 5)
        if len(parts) != 6:
            continue
        pid, effective_uid, real_uid, effective_gid, real_gid = map(int, parts[:5])
        if (effective_uid, real_uid, effective_gid, real_gid) != (uid, uid, gid, gid):
            continue
        target = targets.get(parts[5])
        if target is None:
            continue
        try:
            args = subprocess.check_output(['/bin/ps', '-ww', '-p', str(pid), '-o', 'args='], text=True)
        except subprocess.CalledProcessError:
            continue  # It exited between the two read-only queries.
        if target in browser_profiles and '--user-data-dir=' + str(browser_profiles[target]) + ' ' not in args:
            continue
        match = re.search(r'(?:^|\s)--proxy-server=http://127\.0\.0\.1:(\d+)(?=\s|$)', args)
        if not match or not 1 <= int(match.group(1)) <= 65535:
            continue
        if target in found:
            raise ValueError('检测到多个同类受保护主进程，无法安全确认已有实例')
        found[target] = dict(pid=pid, port=int(match.group(1)))
    return found


def gateway_port(instances):
    ports = {item['port'] for item in instances.values()}
    if len(ports) > 1:
        raise ValueError('已有受保护实例使用不同旧网关端口，保持断网；不会悄悄更换代理地址')
    if ports:
        return ports.pop()  # Migrate a pre-persistence instance without restarting it.
    record = SUPPORT / 'gateway.json'
    if not record.exists():
        return 0
    try:
        saved = json.loads(record.read_text())
        port = saved['port']
        if saved.get('version') != 1 or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError()
        return port
    except (ValueError, KeyError, TypeError):
        raise ValueError('网关端口记录无效，保持断网；为保留现有连接地址，不自动改用随机端口')


def saved_managed_session():
    try:
        return json.loads((SUPPORT / 'gateway.json').read_text()).get('managed') is True
    except (OSError, ValueError, AttributeError):
        return False


def save_gateway_port(port, managed=False):
    with tempfile.NamedTemporaryFile(mode='w', dir=SUPPORT, prefix='.gateway-', delete=False) as f:
        temporary = pathlib.Path(f.name)
        try:
            json.dump(dict(version=1, port=port, managed=managed), f)
            f.flush()
            os.fsync(f.fileno())
            os.replace(temporary, SUPPORT / 'gateway.json')
        finally:
            with contextlib.suppress(FileNotFoundError):
                temporary.unlink()




class Application:
    def __init__(self):
        self.console = resident.Server(SUPPORT) if '--service' in sys.argv else None
        self.gate = None
        self.children = {}
        self.quit = None
        self.firewall_ok = False
        self.audit_stamp = 0.0
        self.audit_count = 0
        self.audit_task = None
        self.verify_isolation = '--verify-isolation' in sys.argv[1:]
        self.vpn_wake = None
        self.latency = 0
        self.good = 0
        self.lock = None
        self.log_handler = None
        self.check_server = None
        self.panel_server = None
        self.panel_socket = None
        self.code_pid = None
        self.code_launchers = {}
        self.code_sessions = 0
        self.santa = None
        self.claude_updates = None
        self.desktop_updater = desktop_update.Updater(native=True)
        self.release_checks = update_checks.Checks(self.desktop_updater)
        self.upgrades = handoff.Center(self, HOME, SUPPORT, emit)
        self.desktop_confirmation = None
        self.santa_required = False
        self.enable_santa = False
        self.outside_claude = None
        self.code_binding = Binding(HOME, SUPPORT)
        self.code_entry = 'guard'
        self.code_check_at = 0.0
        self.blocked_port = 0
        self.uid = os.getuid()
        self.identity = 60000 + self.uid
        self.executables = {
            'claude': tuple(os.fsencode(base / 'Claude.app/Contents/MacOS/Claude') for base in
                            (pathlib.Path('/Applications'), HOME / 'Applications', HOME / 'Downloads',
                             santa_policy.root(self.uid))),
            'chrome': (os.fsencode(CHROME),),
            'chromium': (os.fsencode(chromium_paths(HOME)[0]),),
        }
        self.vpn_result = vpn_check.failure('等待 VPN 必检')
        self.managed_epoch = None
        self.managed_session = False
        self.health = HealthProbe()
        self.vpn_probe = vpn_check.VPNProbe()
        self.vpn_context = None
        self.observations = leak_monitor.Monitor()
        self.manual_marker = None
        self.setup_job = None
        self.setup_configured = False
        self.route_pin = None
        self.route_view = None
        self.route_note = ''
        self.rechecking = False
        self.next_recheck = 0.0
        self.route_read_lock = None
        self.route_batch = None
        self.admission_batch = None

    async def setup(self):
        SUPPORT.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(SUPPORT, 0o700)
        self.lock = open(SUPPORT / 'guard.lock', 'w')
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValueError('统一网关已在运行，请使用已有窗口')
        try:
            self.log_handler = RotatingFileHandler(SUPPORT / 'gateway.log', maxBytes=512 * 1024,
                                                   backupCount=2, encoding='utf-8')
        except OSError as e:
            emit('info', message='无法打开网关日志：' + error_kind(e))
        else:
            self.log_handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
            logger.addHandler(self.log_handler)
            logger.setLevel(logging.INFO)
        # One lightweight relay into the existing core; no config/node copies.
        existing = protected_instances()
        self.managed_session = bool(existing) and saved_managed_session()
        if self.managed_session:
            os.environ['CFC_REQUIRE_MANAGED'] = '1'
        upstream = managed_mihomo.PORT if self.managed_session else UPSTREAM_PORT
        self.gate = Gate(upstream, require_tun=True, require_vpn=True)
        self.gate.backend_current = self.backend_current
        if upstream == UPSTREAM_PORT:
            try:
                self.route_pin = failover.read_pin(SUPPORT)
            except (OSError, ValueError):
                self.route_pin = 'invalid'
                logger.warning('自动切换信任记录无法核验 · 保持阻断')
            if self.route_pin:
                self.route_read_lock = asyncio.Lock()
                self.gate.before_connect = self.admit_route
        # The automatic startup check must never undo an explicit offline choice.
        self.manual_marker = SUPPORT / 'manual-block'
        try:
            self.manual_marker.lstat()
            self.gate.manual = True
        except FileNotFoundError:
            pass
        try:
            saved_port = gateway_port(existing)
            if saved_port in (UPSTREAM_PORT, managed_mihomo.PORT):
                raise ValueError('应用网关端口与代理内核端口冲突')
            port = await self.gate.start(saved_port)
        except OSError:
            raise ValueError('原网关端口被占用，保持断网；不会改用新端口导致现有应用失联')
        save_gateway_port(port, managed=self.managed_session)
        self.children = {target: item['pid'] for target, item in existing.items()}
        async def sink(reader, writer):
            writer.close()
        self.check_server = await asyncio.start_server(sink, '127.0.0.1', 0)
        self.blocked_port = self.check_server.sockets[0].getsockname()[1]
        await self.start_panel()
        if self.gate.manual:
            self.gate.block('保留上次手动断网 · 需手动恢复')
        else:
            self.gate.block('已找回现有受保护实例，等待系统保护自检' if existing else '等待系统防火墙自检')
        emit('info', message='本地网关已启动，仅转发到现有 Clash 127.0.0.1:7893')
        self.santa_required = santa_policy.configured(self.uid)
        self.connect_local_code()

    def connect_local_code(self):
        # Only an installed gateway that acquired the exclusive lock can bind
        # the commands. Installing an update leaves the current session intact.
        binding = self.code_binding
        if pathlib.Path(__file__).resolve().parent != binding.command.parent or not binding.requested():
            return
        try:
            binding.apply()
            self.code_entry = 'claude'
            logger.info('本机 Claude Code 入口已接入 · 等待保护检测通过后允许启动')
        except (OSError, ValueError) as error:
            self.code_entry = 'changed'
            logger.warning('本机 Claude Code 入口未接入 · %s', error)
            emit('info', message='本机 claude 入口未接入，请使用 claude-guard 并检查网关日志')

    def local_code_entry(self):
        # Re-bind only the original, opted-in links after a package upgrade.
        # This is convenience only. Enforcement must precede the first exec.
        if self.code_entry in ('claude', 'changed') and time.monotonic() >= self.code_check_at:
            self.code_check_at = time.monotonic() + 5
            previous = self.code_entry
            try:
                binding = self.code_binding
                if not binding.requested():
                    self.code_entry = 'guard'
                    return self.code_entry
                if not binding.connected():
                    binding.apply()
                    if not binding.connected():
                        raise ValueError('不识别更新后的 Claude Code 入口')
                    logger.info('Claude Code 更新后已重新接入原有链接')
                self.code_entry = 'claude'
            except (OSError, ValueError) as error:
                self.code_entry = 'changed'
                if previous != 'changed':
                    logger.warning('Claude Code 入口无法自动恢复 · 请使用 claude-guard · %s', error)
        return self.code_entry

    async def start_panel(self):
        path = SUPPORT / PANEL_SOCKET_NAME
        try:
            if path.exists() or path.is_symlink():
                info = path.lstat()
                if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                    raise ValueError('代理面板套接字路径已被占用')
                path.unlink()
            self.panel_server = await asyncio.start_unix_server(self.handle_panel, path=str(path), limit=4096)
            self.panel_socket = path
            path.chmod(0o600)
        except (OSError, ValueError) as error:
            logger.warning('无法初始化浏览器保护面板 · %s', error)
            await self.close_panel()

    async def close_panel(self):
        for channel in list(self.code_launchers.values()):
            channel.close()
        if self.panel_server:
            self.panel_server.close()
            await self.panel_server.wait_closed()
            self.panel_server = None
        if self.panel_socket:
            self.panel_socket.unlink(missing_ok=True)
            self.panel_socket = None

    def set_manual(self, blocked):
        if self.manual_marker and not blocked:
            self.manual_marker.unlink(missing_ok=True)
        self.gate.manual = blocked
        self.good = 0
        self.gate.block('手动断网 · 受保护应用已阻断' if blocked else '正在重新检测，连续两次成功后恢复')
        if self.manual_marker and blocked:
            try:
                self.manual_marker.touch(mode=0o600, exist_ok=False)
            except FileExistsError:
                pass
            except OSError as error:
                raise ValueError('当前已阻断，但无法保存断网状态，请勿重启网关') from error

    def panel_status(self):
        gate = self.gate
        logs = []
        with contextlib.suppress(OSError):
            with (SUPPORT / 'gateway.log').open('rb') as log:
                end = log.seek(0, os.SEEK_END)
                log.seek(max(0, end - 24000))
                logs = log.read(24000).decode('utf-8', errors='replace').splitlines()[-40:]
        return dict(ok=True, ready=gate.permitted(), manual=gate.manual, firewall=self.firewall_ok,
                    reason=gate.last_reason, tun=gate.tun_current(), tun_reason=gate.tun_reason,
                    vpn=gate.vpn_current(), vpn_reason=gate.vpn_reason, log=logs,
                    managed=managed_mihomo.selected())

    def santa_state(self):
        if not self.santa_required:
            return dict(ok=False, enabled=False, detail='尚未接入 Santa')
        if not self.audit_current() or not self.santa:
            return dict(ok=False, enabled=True, detail='等待核验 Santa 启动规则')
        return dict(enabled=True, **self.santa)

    def code_status(self):
        if self.santa_required and not self.santa_state()['ok']:
            return dict(ok=False, error=self.santa_state()['detail'])
        if not self.audit_current():
            return dict(ok=False, error='防火墙监测尚未就绪，请检查 Clash Monitor 的系统保护')
        if not self.gate.permitted():
            return dict(ok=False, error=self.gate.last_reason if not self.gate.ready else '代理或隔离检测待复核，请稍后重试')
        if self.code_pid not in self.code_launchers or self.code_launchers[self.code_pid].is_closing():
            return dict(ok=False, error='Claude Code 启动器未就绪，请在 Clash Monitor 重新启用系统保护')
        return dict(ok=True, pid=self.code_pid, port=self.gate.server.sockets[0].getsockname()[1])

    async def code_channel(self, reader, writer, pid, message):
        if message == b'code-listen\n':
            if pid in self.code_launchers:
                return
            self.code_launchers[pid] = writer
            try:
                await reader.read(1)
            finally:
                self.code_launchers.pop(pid, None)
            return
        status = self.code_status()
        if not status['ok'] or message != f'code-start {self.code_pid}\n'.encode():
            logger.warning('Claude Code 启动被拒绝 · %s', status.get('error', '启动器已更换'))
            return
        self.code_sessions += 1
        try:
            writer.write(json.dumps(status).encode() + b'\n')
            await writer.drain()
            logger.info('Claude Code 会话已接入 · pid=%d', pid)
            await reader.read(1)
        finally:
            self.code_sessions -= 1
            logger.info('Claude Code 会话已结束 · pid=%d', pid)

    async def handle_panel(self, reader, writer):
        try:
            uid, gid = ctypes.c_uint(), ctypes.c_uint()
            sock = writer.get_extra_info('socket')
            if (ctypes.CDLL(None).getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0
                    or uid.value != os.getuid()):
                return
            message = await asyncio.wait_for(reader.readline(), 2)
            # Ordinary terminals can only discover the launcher. Do not return
            # logs, accept controls or change the admission state on this path.
            if message == b'code-status\n':
                status = self.code_status()
                if not status['ok']:
                    logger.warning('Claude Code 启动被拒绝 · %s', status['error'])
                writer.write(json.dumps(status).encode() + b'\n')
                await writer.drain()
                return
            if gid.value != self.identity:
                return
            if message == b'code-listen\n' or message.startswith(b'code-start '):
                await self.code_channel(reader, writer, sock.getsockopt(0, 2), message)
                return
            if message in (b'block\n', b'resume\n'):
                self.set_manual(message == b'block\n')
            elif message != b'status\n':
                return
            writer.write(json.dumps(self.panel_status(), ensure_ascii=False).encode() + b'\n')
            await writer.drain()
        except (OSError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    def snapshot(self):
        tun_current = self.gate.tun_current()
        tun_reason = self.gate.tun_reason
        if self.gate.tun_ok and not tun_current:
            tun_reason = 'TUN 状态已过期 · 受保护应用已断网'
        applications = {}
        for target in APP_LABELS:
            active = self.alive(target)
            applications[target] = active
            applications[target + '_pid'] = self.children[target] if active else 0
        return dict(ready=self.gate.permitted(), manual=self.gate.manual,
                    monitoring=self.observations.snapshot(self.gate),
                    code_available=self.code_pid in self.code_launchers, code_sessions=self.code_sessions,
                    code_entry=self.local_code_entry(), santa=self.santa_state(),
                    route=self.route_view.summary() if self.route_view else {},
                    route_note=self.route_note,
                    claude_updates=self.claude_updates if self.audit_current() else None,
                    desktop_update=self.desktop_updater.state,
                    monitor_update=self.release_checks.monitor,
                    runtime=self.upgrades.snapshot(),
                    check_schedule=self.release_checks.snapshot(),
                    outside_claude=-1 if self.outside_claude is None else len(self.outside_claude),
                    reason=self.gate.pause_reason(),
                    firewall=self.audit_current(), audited_processes=self.audit_count,
                    tun=tun_current, tun_device=self.gate.tun_device if tun_current else '', tun_reason=tun_reason,
                    port=self.gate.server.sockets[0].getsockname()[1],
                    upstream=self.gate.upstream_port, latency=self.latency,
                    connections=len(self.gate.connections) // 2,
                    pending=len(self.gate.pending),
                    vpn=self.gate.vpn_current(), vpn_result=self.vpn_result,
                    upload=self.gate.upload, download=self.gate.download,
                    managed=managed_mihomo.owned_by(os.getpid()), **applications)

    def alive(self, target):
        pid = self.children.get(target)
        if not pid:
            return False
        if native is not None:
            for path in self.executables[target]:
                if native.alive(pid, self.uid, self.identity, path):
                    return True
            return False
        try:
            row = subprocess.check_output(['/bin/ps', '-p', str(pid), '-o', 'gid=,rgid=,stat=,comm='], text=True).strip().split(None, 3)
            if len(row) != 4 or int(row[0]) != self.identity or int(row[1]) != self.identity or 'Z' in row[2]:
                return False
            if target == 'claude':
                return '/Claude.app/Contents/MacOS/Claude' in row[3]
            binary = CHROME if target == 'chrome' else chromium_paths(HOME)[0]
            return row[3] == str(binary)
        except (OSError, ValueError, subprocess.CalledProcessError):
            return False

    def audit_current(self):
        return self.firewall_ok and 0 <= firewall_watch.now() - self.audit_stamp < firewall_watch.LEASE

    def invalidate_path(self, reason, detail=''):
        self.gate.vpn_ok = False
        self.vpn_context = None
        self.good = 0
        self.gate.block(reason, detail)
        if self.vpn_wake:
            self.vpn_wake.set()

    def audit_failed(self, reason):
        if self.firewall_ok or self.gate.ready or self.gate.last_reason != reason:
            self.firewall_ok = False
            self.audit_count = 0
            self.invalidate_path(reason)

    def audit_sample(self, sample):
        now = firewall_watch.now()
        updates = sample.get('updates')
        if updates != self.claude_updates:
            self.claude_updates = updates
            desktop = self.desktop_updater
            desktop.verified_version = (updates or {}).get('desktop_version', '')
            desktop.state = dict(desktop.state, original=desktop.verified_version)
            if updates:
                logger.log(logging.INFO if updates['ok'] else logging.WARNING,
                           'Claude 自动复核 · %s', updates['detail'])
        if sample.get('santa') != self.santa:
            self.santa = sample.get('santa')
            if self.santa:
                self.santa_required = True
                logger.log(logging.INFO if self.santa['ok'] else logging.WARNING, 'Santa · %s', self.santa['detail'])
        if self.firewall_ok and not self.audit_current():
            self.audit_failed('防火墙或进程身份监测超时 · 保持阻断')
        if not firewall_watch.valid(sample, now):
            self.audit_failed('防火墙或进程身份监测已过期 · 保持阻断')
        elif (not sample['ok'] and self.gate.audit_pause is None and self.gate.checks_current()
              and sample['checked'] > self.audit_stamp
              and (not self.santa_required or self.santa_state()['ok'])
              and ((sample.get('recheck_ps') is True and not sample.get('recheck_pf')
                    and now - sample['checked'] < firewall_watch.RECHECK_LIMIT)
                   or (sample.get('recheck_pf') is True and not sample.get('recheck_ps')))):
            # Neither signal is a heartbeat. One complete, newer, valid
            # sample must arrive before BOTH the old lease and the retry cap.
            pf = sample.get('recheck_pf') is True
            label = 'PF' if pf else '系统 ps'
            limit = (now + firewall_watch.PF_RECHECK_LIMIT if pf else
                     sample['checked'] + firewall_watch.RECHECK_LIMIT)
            deadline = min(self.audit_stamp + firewall_watch.LEASE, limit)
            timer = asyncio.get_running_loop().call_later(
                deadline - now, self.audit_failed, label + ' 复核超时 · 保持阻断')
            self.gate.audit_pause = AuditPause(asyncio.Event(), deadline, timer, sample['checked'], label)
            if self.gate.available:
                self.gate.available.clear()
            logger.info('%s 复核 · 暂停转发 · %s · 最多 %.0f ms', label, sample.get('reason'), (deadline-now)*1000)
        elif not sample['ok']:
            reason = str(sample.get('reason', '防火墙或进程身份异常'))
            if sample.get('recheck_ps') is True:
                if sample['checked'] <= self.audit_stamp:
                    reason += ' · 复核样本时间未递增'
                elif now - sample['checked'] >= firewall_watch.RECHECK_LIMIT:
                    reason += ' · 首轮采样已超过复核时限'
                else:
                    reason += ' · 网关未放行或已有复核，不能保留连接'
            self.audit_stamp = max(self.audit_stamp, sample['checked'])
            self.audit_failed(reason + ' · 保持阻断')
        elif (type(sample.get('count')) is not int or sample['count'] < 0
              or sample['checked'] <= self.audit_stamp):
            self.audit_failed('进程身份快照无效 · 保持阻断')
        else:
            pause = self.gate.audit_pause
            if pause is not None:
                if (now >= pause.deadline or sample['checked'] <= pause.checked
                        or not self.gate.tun_current() or not self.gate.vpn_current()
                        or not self.gate.proxy_current() or not self.backend_available()
                        or (self.santa_required and not self.santa_state()['ok'])):
                    self.audit_failed(pause.label + ' 复核期间保护失效或超时 · 保持阻断')
                    return
                self.gate.end_audit_pause()
                logger.info('%s 复核通过 · 防火墙与进程树正常', pause.label)
            self.audit_stamp = sample['checked']
            self.audit_count = sample['count']
            if not self.firewall_ok:
                self.good = 0
                self.gate.vpn_ok = False
                self.vpn_context = None
                self.firewall_ok = True
                if self.vpn_wake:
                    self.vpn_wake.set()
                logger.info('PF 与进程树持续核验通过 · gid=%d processes=%d · 重新验证出口及 HTTPS',
                            self.identity, self.audit_count)

    async def watch_audit(self, reader, writer):
        try:
            while True:
                line = await reader.readline()
                if not line:
                    raise ValueError('监测通道已关闭')
                self.audit_sample(json.loads(line))
        except (OSError, ValueError, TypeError) as error:
            self.audit_failed('防火墙监测中断，请重新授权 · ' + str(error)[:200])
        finally:
            writer.close()
            if asyncio.current_task() is self.audit_task and self.firewall_ok and not self.gate.closed:
                self.audit_failed('防火墙监测已停止，请重新授权')

    async def privileged(self, action, target=None):
        if action != 'prepare':
            return await self.run_helper(action, target)
        with firewall_watch.Receiver() as receiver:
            result = await self.run_helper(action, target, receiver.token)
            reader, writer = await receiver.connect()
        try:
            first = await asyncio.wait_for(reader.readline(), 4)
            sample = json.loads(first)
        except BaseException:
            writer.close()
            raise
        if self.audit_task:
            self.audit_task.cancel()
        self.audit_task = asyncio.create_task(self.watch_audit(reader, writer))
        self.audit_sample(sample)
        if not self.firewall_ok:
            raise ValueError(self.gate.last_reason)
        previous = self.code_launchers.get(self.code_pid)
        self.code_pid = result.get('code_pid')
        if previous is not None:
            previous.close()
        if result.get('isolation'):
            logger.info('独立身份防火墙对照实测 · %s', json.dumps(result['isolation'], sort_keys=True))
            self.verify_isolation = False
        logger.info('系统防火墙自检通过 · checks=%d', len(result.get('checks', {})))
        return result

    async def run_helper(self, action, target=None, token=None):
        port = self.gate.server.sockets[0].getsockname()[1]
        script = pathlib.Path(__file__).with_name('firewall.py')
        args = ['/usr/bin/python3', '-I', str(script), action,
                '--uid', str(os.getuid()), '--port', str(port), '--blocked-port', str(self.blocked_port)]
        if target:
            args += ['--target', target]
        if token:
            if self.enable_santa:
                args.append('--enable-santa')
            args += ['--gateway-pid', str(os.getpid()), '--watch-token', token]
            if self.verify_isolation:
                args += ['--verify-isolation']
        command = ' '.join(shlex.quote(part) for part in args)
        applescript = 'do shell script ' + json.dumps(command) + ' with administrator privileges'
        emit('info', message='macOS 需要管理员授权，以安装仅作用于受保护进程的网络规则')
        p = await asyncio.create_subprocess_exec('/usr/bin/osascript', '-e', applescript,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        out, err = await p.communicate()
        if p.returncode:
            raise ValueError('未完成管理员授权或防火墙自检失败：' + (err or out).decode(errors='replace')[-600:])
        try:
            result = json.loads(out)
        except ValueError:
            raise ValueError('管理员助手没有返回有效结果，保护保持关闭')
        if not result.get('ok'):
            if result.get('vpn'):
                self.vpn_result = result['vpn']
                self.gate.update_vpn(self.vpn_result)
                self.good = 0
            raise ValueError(result.get('error', '系统防火墙自检失败'))
        return result

    def probe_current(self, generation):
        return (generation == self.gate.generation and self.gate.tun_current()
                and self.gate.vpn_current() and self.backend_available())

    def backend_available(self):
        return not self.rechecking and (self.gate.backend_current is None or self.gate.backend_current())

    def backend_current(self):
        return not self.rechecking and self.audit_current() and (not managed_mihomo.selected() or
                (self.managed_epoch is not None and managed_mihomo.generation() == self.managed_epoch))

    async def checked_entry(self):
        gate = self.gate
        if not self.route_pin or gate.upstream_port != UPSTREAM_PORT:
            with gate.read_scope('代理路径'):
                return await entry_probe()
        # Batch only clients waiting BEFORE the next actual read. A later
        # admission never consumes a snapshot taken before it arrived.
        key = (gate.generation, gate.upstream_port, self.managed_epoch, self.route_pin)
        if self.route_batch is None or self.route_batch[0] != key:
            self.route_batch = (key, asyncio.create_task(self._route_read(key)))
        return await asyncio.shield(self.route_batch[1])

    async def _route_read(self, key):
        gate = self.gate
        def current():
            return key == (gate.generation, gate.upstream_port, self.managed_epoch, self.route_pin)
        async with self.route_read_lock:
            if self.route_batch and self.route_batch[1] is asyncio.current_task():
                self.route_batch = None
            if not current():
                return ProxyFailure('代理路径检测已失效', '检测环境变化')
            with gate.read_scope('专用代理路径'):
                result = await entry_probe(self.route_pin)
                if not current():
                    return ProxyFailure('代理路径检测已失效', '检测环境变化')
                if isinstance(result, ProxyFailure):
                    self.route_view = None
                    self.route_note = failover.INVALID if result.detail == failover.INVALID else result.reason
                else:
                    path, view = result
                    previous, self.route_view = self.route_view, view
                    if not previous or (previous.active, previous.selected) != (view.active, view.selected):
                        logger.info('专用代理路径 · %s · %s', view.summary()['mode'], view.label)
                    result = (path if view.automatic else
                              ProxyFailure('专用入口回到固定节点 · 等待复核自动组', view.label))
                # Resolve failures here, before releasing paused pumps, even
                # if the original admission caller was cancelled.
                if gate.ready:
                    if isinstance(result, ProxyFailure):
                        self.invalidate_path(result.reason, result.detail)
                    elif self.vpn_context != (gate.tun_device, result, self.managed_epoch):
                        self.invalidate_path('专用代理路径变化 · 重新核验出口')
                return result

    async def admit_route(self):
        generation = self.gate.generation
        # Coalesce only callers already waiting before the read starts. There
        # is no timed cache: a later socket cannot reuse an earlier verdict.
        if self.admission_batch is None:
            self.admission_batch = asyncio.create_task(self._admission_read())
        batch = self.admission_batch
        route = await asyncio.shield(batch)
        if generation != self.gate.generation:
            return False
        if isinstance(route, ProxyFailure):
            self.invalidate_path(route.reason, route.detail)
            return False
        if self.vpn_context != (self.gate.tun_device, route, self.managed_epoch):
            self.invalidate_path('新连接前检测到代理路径变化 · 重新核验出口')
            return False
        return await self.gate.wait_for_checks(generation)

    async def _admission_read(self):
        self.admission_batch = None
        return await self.checked_entry()

    async def recheck_pool(self):
        view, gate = self.route_view, self.gate
        def blocked():
            return (not gate.ready and not gate.manual and not gate.closed and gate.tun_current()
                    and gate.upstream_port == UPSTREAM_PORT and self.audit_current()
                    and (not self.santa_required or self.santa_state()['ok']))
        if (not view or not self.route_pin or not blocked() or self.rechecking
                or time.monotonic() < self.next_recheck):
            return
        self.rechecking = True
        self.next_recheck = time.monotonic() + 30
        self.invalidate_path('复查可信自动切换组 · 等待重新核验出口')
        try:
            self.route_note = await asyncio.to_thread(failover.maintain, sys.modules[__name__], view, blocked)
        except failover.ERRORS as error:
            self.route_note = (failover.UNSHARED if str(error) == failover.UNSHARED
                               else '自动切换复查未完成，等待下一轮')
        finally:
            self.rechecking = False
            if self.vpn_wake:
                self.vpn_wake.set()
        logger.info('自动切换 · %s', self.route_note)

    async def watch_route(self):
        while True:
            await asyncio.sleep(1)
            gate = self.gate
            if (gate.manual or gate.upstream_port != UPSTREAM_PORT or not self.backend_available()
                    or not gate.tun_current()):
                continue
            generation = gate.generation
            route = await self.checked_entry()
            if generation != gate.generation or gate.manual or not self.backend_available():
                continue
            if isinstance(route, ProxyFailure):
                if gate.ready or gate.vpn_ok or self.vpn_context is not None:
                    self.invalidate_path(route.reason, route.detail)
                if self.route_view and not self.route_view.automatic:
                    await self.recheck_pool()
            elif self.vpn_context and self.vpn_context != (gate.tun_device, route, self.managed_epoch):
                self.invalidate_path('自动切换检测到路径变化 · 等待新的出口验证')

    async def probe_proxy(self, generation, retry=False):
        started = time.monotonic()
        route = await self.checked_entry()
        if generation != self.gate.generation:
            return None
        if isinstance(route, ProxyFailure):
            self.invalidate_path(route.reason, route.detail)
            return route
        failure = None
        if self.vpn_context is not None:
            context = (self.gate.tun_device, route, self.managed_epoch)
            if context != self.vpn_context:
                self.invalidate_path('代理路径或隔离环境已变化 · 等待新的出口验证')
                return ProxyFailure('代理路径已变化', '旧出口验证已撤销')
        if self.probe_current(generation):
            cold = not self.gate.ready
            failure = await self.health.probe(self.gate.upstream_port, retry=retry or cold,
                                              generation=(generation, route))
        self.latency = int((time.monotonic() - started) * 1000)
        return failure

    async def probe_cycle(self, generation, budget):
        failure = await self.probe_proxy(generation)
        retried = failure and failure.retryable and self.probe_current(generation)
        if retried:
            self.route_note = 'HTTPS 握手或响应超时，正在原路径重试'
            action = '保持连接并重试' if self.gate.ready else '保持阻断并自动重试'
            logger.info('%s · %s elapsed_ms=%d · %s · 本轮总预算 %.1fs',
                        failure.reason, failure.detail, self.latency, action, budget)
            failure = await self.probe_proxy(generation, retry=True)
        if failure is None and self.probe_current(generation) and self.vpn_context is not None:
            route = await self.checked_entry()
            if generation != self.gate.generation:
                return ProxyFailure('健康检测期间保护状态已变化', '旧出口验证已撤销')
            if isinstance(route, ProxyFailure):
                self.invalidate_path(route.reason, route.detail)
                return route
            if self.vpn_context != (self.gate.tun_device, route, self.managed_epoch):
                self.invalidate_path('健康检测期间代理路径变化 · 等待重新验证')
                return ProxyFailure('代理路径已变化', '旧出口验证已撤销')
        if retried and failure is None and self.probe_current(generation):
            logger.info('HTTPS 探测重试成功 · elapsed_ms=%d', self.latency)
        return failure

    async def monitor(self):
        last_generation = self.gate.generation
        while True:
            if self.gate.generation != last_generation:
                self.good = 0
                last_generation = self.gate.generation
            if not self.backend_available() or not self.gate.tun_current() or not self.gate.vpn_current():
                self.good = 0
                await asyncio.sleep(0.5)
                continue
            if self.gate.ready and not self.gate.proxy_current():
                self.invalidate_path(PROXY_EXPIRED)
                continue
            generation = self.gate.generation
            permitted = self.gate.permitted()
            budget = (MANAGED_PROBE_CYCLE_BUDGET if self.gate.upstream_port == managed_mihomo.PORT
                      else PROBE_CYCLE_BUDGET)
            # Only a check started with fresh health can finish its bounded retry.
            # A block clears this deadline immediately; a stalled check cannot renew it.
            if permitted:
                self.gate.probe_deadline = time.monotonic() + budget
            try:
                failure = await asyncio.wait_for(self.probe_cycle(generation, budget), budget)
            except asyncio.TimeoutError:
                await self.health.close()
                failure = ProxyFailure('代理健康检查整轮超时',
                                       f'cycle_budget={budget}s', request_timeout=True)
            finally:
                self.gate.probe_deadline = 0.0
            if not self.probe_current(generation):
                self.good = 0
                # Yield even when the path failed synchronously during a probe.
                await asyncio.sleep(0.1)
                continue
            if failure:
                self.good = 0
                if failure.retryable and permitted:
                    # Preserve the last valid result only until its original expiry.
                    await asyncio.sleep(max(0, self.gate.last_success + PROXY_LEASE - time.monotonic()))
                    if self.probe_current(generation):
                        self.invalidate_path(PROXY_EXPIRED, failure.reason + ' · ' + failure.detail)
                else:
                    self.invalidate_path(failure.reason + ' · 网关已阻断', failure.detail)
                if failure.retryable and not self.gate.ready:
                    self.route_note = 'HTTPS 连续超时，保持阻断'
                    await self.recheck_pool()
            else:
                self.good += 1
                if self.firewall_ok and (permitted or (self.good >= 2 and not vpn_check.retryable(self.vpn_result))):
                    self.gate.healthy()
                    if self.gate.permitted() and not vpn_check.retryable(self.vpn_result):
                        self.route_note = ''
                    if not permitted and self.gate.permitted():
                        emit('info', message='保护检查已通过，网关转发已恢复')
                elif not self.firewall_ok and self.good >= 2 and not self.gate.manual:
                    self.gate.last_reason = 'TUN 与代理已就绪 · 请先启用系统保护'
            # Validate recovery promptly. Never substitute an exit result for HTTPS.
            await asyncio.sleep(2 if self.gate.ready or self.gate.manual else 0.5)

    async def monitor_vpn(self):
        self.vpn_wake = asyncio.Event()
        attempts, previous_context = 0, None
        while True:
            self.vpn_wake.clear()
            if not self.backend_available() or not self.gate.tun_current():
                self.gate.vpn_ok = False
                await asyncio.sleep(0.5)
                continue
            generation, device = self.gate.generation, self.gate.tun_device
            route = await self.checked_entry()
            if generation != self.gate.generation or not self.backend_available():
                continue
            if isinstance(route, ProxyFailure):
                self.invalidate_path(route.reason, route.detail)
                self.good = 0
                await asyncio.sleep(1)
                continue
            context = (device, route, self.managed_epoch)
            if self.vpn_context is not None and context != self.vpn_context:
                self.invalidate_path('代理路径或隔离环境已变化 · 等待新的出口验证')
                generation = self.gate.generation
                self.vpn_wake.clear()
            if previous_context != context:
                attempts = 0
                previous_context = context
            self.vpn_context = context
            report = await self.vpn_probe.probe(device, self.gate.server.sockets[0].getsockname()[1],
                                                generation=(generation, context))
            if (generation != self.gate.generation or not self.backend_available()
                    or not self.gate.tun_current() or device != self.gate.tun_device):
                self.good = 0
                continue
            for detail in report.get('exit', {}).get('diagnostics', []):
                logger.info('出口查询结果 · source=%s kind=%s http=%s elapsed_ms=%s · %s · cause=%s',
                            detail.get('source'), detail.get('kind'), detail.get('http'),
                            detail.get('elapsed_ms'), detail.get('detail'), detail.get('cause'))
            if not report.get('ok') and not vpn_check.retryable(report):
                # Unsafe evidence is applied immediately, without another path RPC.
                self.route_note = ''
                self.vpn_result = report
                self.gate.update_vpn(report)
                self.good = attempts = 0
                await asyncio.sleep(vpn_check.RETRY_INTERVAL)
                continue
            # Do not accept a pooled tunnel result after a node/config change.
            current_route = await self.checked_entry()
            if (generation != self.gate.generation or not self.backend_available()
                    or not self.gate.tun_current() or device != self.gate.tun_device):
                self.good = 0
                continue
            if isinstance(current_route, ProxyFailure) or current_route != route:
                self.invalidate_path('出口检测期间代理路径失效或变化 · 等待重新验证',
                                     current_route.detail if isinstance(current_route, ProxyFailure) else '')
                continue
            self.vpn_result = report
            previous = self.gate.vpn_current()
            self.gate.update_vpn(report)
            self.observations.note_exit(report)
            temporary = vpn_check.retryable(report)
            attempts = attempts + 1 if temporary else 0
            if temporary:
                self.route_note = failover.exit_note(report, self.route_view)
                logger.info('出口查询有界重试 · attempt=%d/%d · previous_valid=%s',
                            attempts, vpn_check.MAX_ATTEMPTS, previous)
                if attempts >= vpn_check.MAX_ATTEMPTS:
                    logger.info('专用线路复核 · %s', self.route_note)
                    self.gate.exit_unavailable(
                        '出口查询重试已用尽 · 无法确认出口，保持阻断',
                        '；'.join(str(item.get('detail', '')) for item in report.get('exit', {}).get('diagnostics', [])))
                    self.good = 0
                    attempts = 0
                    if failover.transport_failure(report):
                        await self.recheck_pool()
                elif self.gate.vpn_current():
                    self.vpn_result = dict(report, reason=self.gate.vpn_reason)
            if not previous or not report.get('ok'):
                self.good = 0
            if report.get('ok') and not self.gate.ready and not self.gate.manual:
                emit('info', message='保护检查已通过；等待代理连续两次检测')
            delay = vpn_check.INTERVAL if report.get('ok') else vpn_check.RETRY_INTERVAL
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self.vpn_wake.wait(), delay)

    async def monitor_tun(self):
        while True:
            managed = managed_mihomo.selected()
            epoch = managed_mihomo.generation() if managed else None
            if managed and epoch != self.managed_epoch:
                self.managed_epoch = None
                self.gate.tun_ok = self.gate.vpn_ok = False
                self.good = 0
                self.gate.block('内置 Mihomo 已重启或退出 · 重新执行保护检查')
            with self.gate.read_scope('TUN'):
                ok, device, reason = await tun_probe()
                if managed and (not epoch or managed_mihomo.generation() != epoch):
                    reason = ('系统防火墙规则发生变化' if (managed_mihomo.runtime() / 'filter-error').exists()
                              else '内置 Mihomo 尚未就绪')
                    ok, device, reason = False, '', reason + ' · 受保护应用已断网'
                self.managed_epoch = epoch if managed and ok else None
                was_current = self.gate.tun_current()
                changed = was_current and self.gate.tun_device != device
                self.gate.update_tun(ok, device, reason)
                if not ok or not was_current or changed:
                    self.good = 0
                    self.gate.vpn_ok = False
                    self.vpn_context = None
                    if changed and ok:
                        self.gate.block('TUN 设备变化 · 重新验证出口')
                    if ok and self.vpn_wake:
                        self.vpn_wake.set()
            await asyncio.sleep(0.5)

    async def monitor_external_claude(self):
        # A direct launch without our group never traverses Gate. Closing Gate
        # would disrupt protected sessions without stopping that process.
        next_peers = 0
        port = self.gate.server.sockets[0].getsockname()[1]
        while True:
            try:
                observed = await asyncio.to_thread(native.outside_claude, self.uid, self.identity)
            except (OSError, ValueError):
                observed = None
            if self.outside_claude != observed:
                if observed is None:
                    logger.warning('无法核实网关外的 Claude 进程')
                elif observed:
                    logger.warning('发现外部启动的 Claude，未受网关保护 · pid=%s', observed)
                elif self.outside_claude:
                    logger.info('前次检测到的网关外 Claude 进程已退出')
                self.outside_claude = observed
            if time.monotonic() >= next_peers:
                await self.observations.check_peers(native, self.uid, self.identity, port)
                next_peers = time.monotonic() + leak_monitor.PEER_INTERVAL
            await asyncio.sleep(1)

    async def status_loop(self):
        while True:
            if self.gate.backend_current and self.firewall_ok and not self.audit_current():
                self.audit_failed('防火墙或进程身份监测超时 · 保持阻断')
            if self.gate.ready and not self.gate.tun_current():
                self.good = 0
                self.invalidate_path('网络隔离状态检测超时 · 受保护应用已断网')
            elif self.gate.ready and not self.gate.vpn_current():
                self.good = 0
                self.invalidate_path('VPN 检测已过期或未通过 · 保持阻断')
            elif self.gate.ready and not self.gate.proxy_current():
                self.invalidate_path(PROXY_EXPIRED,
                                f'health_age_ms={int((time.monotonic() - self.gate.last_success) * 1000)} '
                                f'cycle_deadline={self.gate.probe_deadline:.3f}')
            if not self.upgrades.busy():
                self.release_checks.tick(self, SUPPORT, claude_binary)
                if self.console:
                    self.upgrades.tick()
            emit('status', **self.snapshot())
            await asyncio.sleep(0.5)

    async def launch(self, target):
        if target not in APP_LABELS:
            raise ValueError('未知应用')
        label = APP_LABELS[target]
        if (managed_mihomo.bundle(HOME) / 'mihomo').is_file() and not managed_mihomo.owned_by(os.getpid()):
            raise ValueError('请先启用内置 Mihomo')
        if not self.gate.permitted():
            raise ValueError('网络隔离、代理与出口必检必须全部通过，才能启动软件')
        if self.alive(target):
            emit('info', message='此应用已通过统一网关运行')
            return
        if running_targets()[target]:
            raise ValueError('请先保存工作并完全退出当前 %s，再从这里启动；现有进程无法补加专用防火墙身份' % label)
        if target == 'claude':
            if self.santa_required and not self.santa_state()['ok']:
                raise ValueError(self.santa_state()['detail'])
            claude_binary()
        elif not (CHROME if target == 'chrome' else chromium_paths(HOME)[0]).is_file():
            raise ValueError('未安装 Google Chrome' if target == 'chrome' else '未安装 Clash Chromium')
        result = await self.privileged('launch', target)
        self.children[target] = result['pid']
        await asyncio.sleep(0.7)
        if not self.alive(target):
            raise ValueError('应用启动后立即退出，请查看本地 applications.log')
        if target == 'claude' and result.get('desktop_version') and self.santa_required:
            self.desktop_confirmation = asyncio.create_task(self.confirm_desktop(
                result['pid'], result['desktop_version'], self.gate.generation))
        emit('info', message=label + ' 已在专用防火墙身份下启动')

    async def confirm_desktop(self, pid, version, generation):
        def check():
            if (self.children.get('claude') != pid or not self.alive('claude')
                    or generation != self.gate.generation or not self.gate.permitted()
                    or not self.audit_current() or not self.santa_state()['ok']):
                raise desktop_update.UpdateError('进程或网关保护已变化，保留原有备份')
        try:
            await asyncio.sleep(5)
            check()
            if await asyncio.to_thread(desktop_update.confirm, SUPPORT, version, check):
                self.desktop_updater.state = dict(phase='current', original=version,
                    detail=f'{version} 已通过受保护启动复核，已保留上一版可供回滚。')
        except Exception as exc:
            logger.warning('Claude Desktop 更新复核未完成 · %s', desktop_update.update_error(exc))

    async def authorize(self, target):
        use_managed = target == 'chromium' or self.managed_session or (managed_mihomo.bundle(HOME) / 'mihomo').is_file()
        if use_managed and not managed_mihomo.owned_by(os.getpid()):
            if not self.managed_session and any(self.alive(app) for app in APP_LABELS):
                raise ValueError('请先退出由旧网关启动的受保护应用，再打开 Clash Chromium')
            await asyncio.to_thread(managed_mihomo.ensure_profile, HOME)
            self.firewall_ok = False
            self.good = 0
            self.gate.tun_ok = self.gate.vpn_ok = False
            self.gate.block('正在启动内置 Mihomo · 浏览器保持断网')
            self.gate.upstream_port = managed_mihomo.PORT
            os.environ['CFC_REQUIRE_MANAGED'] = '1'
            await self.privileged('prepare', 'chromium')
            self.managed_session = True
            save_gateway_port(self.gate.server.sockets[0].getsockname()[1], managed=True)
            logger.info('内置 Mihomo GLOBAL 已启动，等待隔离与出口检测通过')
        else:
            await self.privileged('prepare')
        # Update the UI before unlocking pending launches and setup actions.
        emit('status', **self.snapshot())
        emit('info', authorized=True, message='系统防火墙自检通过，TUN 与代理检测通过后才能启动受保护应用')

    async def inspect_setup(self):
        try:
            report = await asyncio.to_thread(setup_checks.inspect, sys.modules[__name__],
                                             configure=not self.setup_configured)
            self.setup_configured = True
            emit('setup', report=report)
        except Exception as error:
            logger.warning('设置向导检查未完成 · %s', error_kind(error))
            emit('setup', report=None)

    async def commands(self):
        if self.console:
            await self.console.start()
        else:
            reader = asyncio.StreamReader()
            protocol = asyncio.StreamReaderProtocol(reader)
            transport, _ = await asyncio.get_running_loop().connect_read_pipe(lambda: protocol, sys.stdin)
        while True:
            try:
                if self.console:
                    try:
                        if self.console.connected:
                            sender, command = await self.console.commands.get()
                        else:
                            sender, command = await asyncio.wait_for(self.console.commands.get(), 20)
                    except asyncio.TimeoutError:
                        if not self.console.connected:
                            self.quit.set()
                            return
                        continue
                    if sender not in resident.clients and command['action'] not in ('quit', 'block'):
                        continue
                else:
                    line = await reader.readline()
                    if not line:
                        self.quit.set()
                        return
                    command = json.loads(line)
                action = command['action']
                if action == 'setup':
                    if self.setup_job is None or self.setup_job.done():
                        self.setup_job = asyncio.create_task(self.inspect_setup())
                elif action == 'launch':
                    await self.launch(command['target'])
                elif action == 'auto-authorize' and self.upgrades.confirm:
                    # Never start an administrator action from a replacement console.
                    emit('status', **self.snapshot())
                    emit('info', authorized=True, message='正在核验新版控制台连接')
                elif action == 'auto-authorize' and self.audit_current() and not self.verify_isolation:
                    emit('status', **self.snapshot())
                    emit('info', authorized=True, message='已连接正在运行的网关，沿用本次防火墙核验')
                elif action in ('authorize', 'santa', 'auto-authorize'):
                    self.enable_santa = action == 'santa'
                    try:
                        await self.authorize(command.get('target'))
                    finally:
                        self.enable_santa = False
                        self.santa_required = self.santa_required or santa_policy.configured(self.uid)
                elif action in ('block', 'resume'):
                    self.set_manual(action == 'block')
                elif action == 'sample-dns':
                    if self.gate.permitted():
                        self.observations.request()
                elif action == 'update-interval':
                    self.release_checks.configure(command['target'])
                elif action == 'auto-upgrade':
                    self.upgrades.automatic = command.get('target') == 'on'
                elif action == 'console-ready' and self.console:
                    self.upgrades.acknowledge(sender, command.get('target'))
                elif action in ('santa-install', 'monitor-apply') and self.console:
                    if not self.release_checks.jobs:
                        self.upgrades.start(action)
                    else:
                        emit('info', message='请等待当前版本查询完成')
                elif action == 'check-updates':
                    if not self.upgrades.busy():
                        self.release_checks.tick(self, SUPPORT, claude_binary, manual=True)
                        if self.console:
                            self.upgrades.tick(manual=True)
                elif action == 'desktop-prepare':
                    emit('info', message='请使用 Claude 菜单中的“检查更新…”，不会重新安装')
                elif action in ('desktop-check', 'desktop-rollback'):
                    binary = claude_binary()
                    self.desktop_updater.start(self, SUPPORT, binary.parents[2] if binary else None,
                                               False, action == 'desktop-rollback')
                elif action == 'desktop-cancel':
                    self.desktop_updater.cancelled = True
                elif action == 'quit':
                    self.quit.set()
                    return
            except (ValueError, KeyError, OSError, asyncio.TimeoutError) as e:
                logger.error('网关控制操作失败 · %s', e)
                emit('error', message=str(e))

    async def run(self):
        tasks = []
        # Python 3.9 binds Event to the loop at construction. Build it inside run,
        # never before asyncio.run() has installed the active event loop.
        self.quit = asyncio.Event()
        try:
            await self.setup()
            def stop_signal(sig):
                emit('info', message='收到退出信号：' + str(sig))
                self.quit.set()
            for sig in (signal.SIGTERM, signal.SIGINT):
                asyncio.get_running_loop().add_signal_handler(sig, stop_signal, sig)
            tasks = [asyncio.create_task(self.monitor()), asyncio.create_task(self.monitor_tun()), asyncio.create_task(self.monitor_vpn()), asyncio.create_task(self.status_loop()),
                     asyncio.create_task(self.commands()), asyncio.create_task(self.observations.run(self.gate))]
            if self.route_pin:
                tasks.append(asyncio.create_task(self.watch_route()))
            if native is not None:
                tasks.append(asyncio.create_task(self.monitor_external_claude()))
            quit_task = asyncio.create_task(self.quit.wait())
            done, _ = await asyncio.wait(tasks + [quit_task], return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if task.exception():
                    raise task.exception()
                if task is not quit_task and not self.quit.is_set():
                    raise RuntimeError('后台任务意外结束：' + task.get_coro().__name__)
            quit_task.cancel()
        except Exception as e:
            emit('fatal', message=str(e))
        finally:
            self.release_checks.stopped = True
            self.desktop_updater.cancelled = True
            tasks.extend(self.release_checks.jobs.values())
            if self.setup_job:
                tasks.append(self.setup_job)
            if self.desktop_confirmation:
                tasks.append(self.desktop_confirmation)
            if self.gate:
                await self.gate.close()
            await self.upgrades.stop()
            if self.console:
                await self.console.close()
            if self.audit_task:
                tasks.append(self.audit_task)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await self.health.close()
            await self.vpn_probe.close()
            if self.check_server:
                self.check_server.close()
                await self.check_server.wait_closed()
            await self.close_panel()
            if self.log_handler:
                logger.removeHandler(self.log_handler)
                self.log_handler.close()
            if self.lock:
                self.lock.close()
            # PF rules persist if this gateway exits; protected applications stay blocked.


if __name__ == '__main__':
    if '--attach' in sys.argv:
        resident.attach(SUPPORT)
    else:
        asyncio.run(Application().run())
