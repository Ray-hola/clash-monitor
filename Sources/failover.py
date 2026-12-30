"""Opt-in monitoring for a dedicated, local Mihomo selector.

The controller owns fallback. We pin the approved inline definitions, never
choose a leaf (or GLOBAL), and only refresh health after the gate has closed.
"""
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import http.client
import json
import os
import re
import stat
import subprocess
from urllib.parse import quote, urlencode

FILE = 'fallback-v1.sha256'
INVALID = '自动切换组或节点配置有变，请重新确认可信节点'
UNSHARED = '专用组可能与其他应用共用，仅观察，不改动代理'
TEST_URLS = {'http://www.gstatic.com/generate_204', 'https://www.gstatic.com/generate_204',
             'https://cp.cloudflare.com/generate_204'}
ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError,
          http.client.HTTPException, subprocess.SubprocessError)


def read_pin(support):
    path = support / FILE
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size != 65:
        raise ValueError('自动切换信任记录权限或格式异常')
    pin = path.read_text().strip()
    if not re.fullmatch('[a-f0-9]{64}', pin):
        raise ValueError('自动切换信任记录无效')
    return pin


def enroll(core):
    # Deliberate local enrollment only. Never auto-learn a changed subscription.
    support = core.SUPPORT
    if support.resolve(strict=True) != support or support.stat().st_uid != os.getuid() or support.stat().st_mode & 0o077:
        raise ValueError('网关目录不安全')
    _, view = core.inspect_entry(enroll=True)
    if not view.automatic:
        raise ValueError('请先选择要信任的自动切换组')
    path = support / FILE
    if read_pin(support) == view.pin:
        return
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'w') as f:
        f.write(view.pin + '\n')


@lru_cache(maxsize=4)
def profile(path, digest):
    # Digest inline proxy definitions separately so harmless edits outside
    # this group do not require re-enrollment. No credentials in the cache.
    with path.open('rb') as stream:
        data = stream.read((2 << 20) + 1)
    if hashlib.sha256(data).digest() != digest:
        raise ValueError(INVALID)
    ruby = r'''
require 'yaml'
require 'json'
require 'digest'
c = YAML.safe_load(STDIN.read, permitted_classes: [Symbol])
seen = {}
(c['proxies'] || []).each do |p|
  k = p.fetch('name')
  raise 'duplicate' if seen.key?(k)
  seen[k] = [p.fetch('type').downcase, Digest::SHA256.hexdigest(JSON.generate(p.sort.to_h))]
end
listeners = (c['listeners'] || []).map do |entry|
  raise 'invalid listener' unless entry.is_a?(Hash)
  entry.select { |key,_| %w[port listen type proxy].include?(key) }
end
puts JSON.generate([seen, listeners])
'''
    result = subprocess.run(['/usr/bin/ruby', '--disable-gems', '-e', ruby], input=data, capture_output=True, timeout=1.8)
    if result.returncode:
        raise ValueError(INVALID)
    definitions, listeners = json.loads(result.stdout)
    # Do not expose a mutable cached list to the route checker.
    return definitions, json.dumps(listeners)


@dataclass(frozen=True)
class View:
    pin: str
    group: str
    fallback: str
    members: tuple
    selected: str
    active: str
    states: tuple
    url: str

    @property
    def automatic(self):
        return self.selected == self.fallback

    @property
    def label(self):
        # Stable indices in configured fallback order, no IPs, account names or keys.
        return '节点 %d' % (self.members.index(self.active) + 1)

    def summary(self):
        def status(value):
            return '可用' if value is True else '未响应' if value is False else '待测'
        return dict(mode='自动切换' if self.automatic else '固定节点', active=self.label,
                    members=' · '.join(f'{i} {status(s)}' for i, s in enumerate(self.states, 1)))


def describe(group, proxies, path, digest, pin):
    root = proxies[group]
    pools = [k for k in root.get('all') or () if proxies[k]['type'].lower() == 'fallback']
    if len(pools) != 1 or group in ('.', '..'):
        raise ValueError(INVALID)
    pool = pools[0]
    auto = proxies[pool]
    members = tuple(auto['all'])
    if (root['type'].lower() != 'selector' or not 2 <= len(members) <= 8
            or len(set(members)) != len(members) or auto['now'] not in members
            or root['now'] not in (*members, pool) or root.get('dialer-proxy') or auto.get('dialer-proxy')):
        raise ValueError(INVALID)
    defs, _ = profile(path, digest)
    approved, states = [], []
    url = auto.get('testUrl') or ''
    for name in members:
        p = proxies[name]
        if (name not in defs or defs[name][0] != p['type'].lower() or p.get('dialer-proxy')
                or p.get('provider-name') or p.get('all') or name in ('.', '..') or not name):
            raise ValueError(INVALID)
        approved.append([name, defs[name]])
        # Metric data are optional hints. Never treat them as admission evidence.
        extra = p.get('extra')
        sample = extra.get(url) if isinstance(extra, dict) else None
        state = sample.get('alive') if isinstance(sample, dict) and sample.get('history') else None
        states.append(state if type(state) is bool else None)
    actual = hashlib.sha256(json.dumps([group, pool, approved, url], ensure_ascii=True).encode()).hexdigest()
    if pin is not None and pin != actual:
        raise ValueError(INVALID)
    active = auto['now'] if root['now'] == pool else root['now']
    return View(actual, group, pool, members, root['now'], active, tuple(states), url)


def isolated(view, proxies, listeners, mode, *, restore_selector=False):
    # Rule mode may share this group even without another listener.
    if mode != 'global' or len(listeners) != 1 or listeners[0].get('proxy') != view.group:
        return False
    protected = {view.group, view.fallback}
    glob = proxies.get('GLOBAL', {}).get('now')
    if not glob or glob == view.group or glob not in proxies:
        return False
    # GLOBAL -> fallback does not traverse the private selector. Only allow
    # restoring that selector, never testing or modifying the shared pool.
    if glob == view.fallback:
        if not restore_selector or proxies[glob].get('type', '').lower() != 'fallback':
            return False
    elif proxies[glob].get('all'):
        return False
    for k, p in proxies.items():
        if p.get('dialer-proxy') in protected:
            return False
        if k not in ('GLOBAL', view.group) and protected.intersection(p.get('all') or []):
            return False
    return True


def _request(core, method, path, payload=None, timeout=0.6):
    conn = core.UnixController(core.clash_controller_path())
    try:
        conn.connect()
        conn.sock.settimeout(timeout)
        conn.request(method, path, json.dumps(payload) if payload else None, {'Content-Type':'application/json'})
        r = conn.getresponse()
        body = r.read(65537)
        if len(body) > 65536 or r.status not in (200, 204):
            raise ValueError('代理控制器未确认请求')
        return json.loads(body) if body and method == 'GET' else {}
    finally:
        conn.close()


def maintain(core, observed, still_blocked):
    """Called only behind an explicit gate barrier. No route is admitted here."""
    def current(expected):
        if not still_blocked() or core.managed_mihomo.selected():
            raise ValueError('暂停复查')
        mode = _request(core, 'GET', '/configs').get('mode')
        global_selection = None

        def check(view, proxies, listeners):
            nonlocal global_selection
            if not isolated(view, proxies, listeners, mode, restore_selector=not observed.automatic):
                raise ValueError(UNSHARED)
            global_selection = proxies['GLOBAL']['now']

        _, live = core.inspect_entry(pin=observed.pin, maintenance_check=check)
        if not still_blocked() or core.managed_mihomo.selected():
            raise ValueError('暂停复查')
        if live.selected != expected:
            raise ValueError('路径已变化，重新核验')
        return live, global_selection

    live, global_before = current(observed.selected)
    if not live.automatic:
        # Clash Verge can restore a previously persisted fixed choice on reload.
        _request(core, 'PUT', '/proxies/' + quote(live.group, safe=''), {'name':live.fallback})
        _, global_after = current(live.fallback)
        if global_before != global_after:
            raise ValueError('复查期间全局路径发生变化')
        return '已恢复可信自动组，等待重新核验出口'
    # Use the group's existing public connectivity test, never an arbitrary
    # subscription URL. Test individual leaves: /group/.../delay clears selection.
    if live.url not in TEST_URLS:
        return '沿用代理组自身的定期检测'
    tested = 0
    for name in (live.active, *(n for n in live.members if n != live.active)):
        current(observed.selected)
        try:
            result = _request(core, 'GET', '/proxies/' + quote(name, safe='') + '/delay?' +
                              urlencode({'url':live.url, 'timeout':3500, 'expected':'204'}), timeout=4)
            if type(result.get('delay')) is int and result['delay'] > 0:
                tested += 1
        except ERRORS:
            pass
        if tested:
            break
    return ('可信节点测速有响应，等待出口和 HTTPS 复核' if tested else
            '可信节点测速均未确认，保持阻断并继续复查')


def transport_failure(report):
    items = report.get('exit', {}).get('diagnostics')
    values = [e.get('kind') for e in items if isinstance(e, dict)] if isinstance(items, list) else []
    return (sum(k in ('timeout', 'connect_or_tls') for k in values) >= 2
            and all(k in ('timeout', 'connect_or_tls', 'rate_limited_skip') for k in values))


def exit_note(report, view):
    diagnostics = report.get('exit', {}).get('diagnostics', [])
    kinds = {x['kind'] for x in diagnostics if isinstance(x, dict) and isinstance(x.get('kind'), str)}
    if kinds and kinds <= {'rate_limited_skip', 'http_status'}:
        return '出口查询服务限流或响应异常'
    if kinds and kinds <= {'timeout', 'connect_or_tls', 'rate_limited_skip'}:
        if view and view.states[view.members.index(view.active)] is False:
            return view.label + ' 未响应，出口查询连接失败'
        return '出口查询连接超时或握手失败'
    return '出口查询未取得有效结果'


if __name__ == '__main__':
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if sys.argv[1:] != ['--trust-current-fallback']:
        raise SystemExit('仅支持 --trust-current-fallback')
    import guard
    enroll(guard)
    print('已记录当前自动切换组的配置摘要')
