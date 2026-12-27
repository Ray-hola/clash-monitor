"""Read-only observations. Only the existing gateway can grant network access."""
import asyncio
import contextlib
import json
import logging
import re
import time

import vpn_check

logger = logging.getLogger('cfc.gateway')
INTERVAL = 300
RETRY = 30
# Includes process startup and local admission checks before parallel 8s requests.
TIMEOUT = 13
PEER_INTERVAL = 5
SOURCES = {'dns-fastly': 'Fastly', 'dns-surfshark': 'Surfshark',
           'dns-v4': 'BrowserLeaks IPv4', 'dns-v6': 'BrowserLeaks IPv6'}
ERRORS = {'timeout': '超时', 'connect_or_tls': '连接或握手失败',
          'tls_certificate': '证书验证失败', 'response_transport': '响应中断',
          'invalid_json': '响应格式无效', 'oversize': '响应过大',
          'no_resolver': '无解析器数据', 'task_failed': '任务中断'}


def failed_sources(data):
    diagnostics = data.get('diagnostics')
    if diagnostics is None:  # Older checker builds only return an aggregate.
        return []
    if not isinstance(diagnostics, dict) or diagnostics.keys() != SOURCES.keys():
        raise ValueError()
    failures = []
    for key, label in SOURCES.items():
        row = diagnostics[key]
        if not isinstance(row, dict) or not isinstance(row.get('kind'), str):
            raise ValueError()
        kind, elapsed = row['kind'], row.get('ms')
        if elapsed is not None and (type(elapsed) is not int or not 0 <= elapsed <= TIMEOUT * 1000):
            raise ValueError()
        if kind == 'sample':
            continue
        if re.fullmatch('http_[1-5][0-9]{2}', kind):
            reason = 'HTTP ' + kind[-3:]
        elif kind in ERRORS:
            reason = ERRORS[kind]
        else:
            raise ValueError()
        duration = f'（{elapsed} ms）' if elapsed is not None else ''
        failures.append(f'{label} {reason}{duration}')
    if len(failures) + data['sources'] != len(SOURCES):
        raise ValueError()
    return failures


def dns_summary(data):
    """Never display untrusted free-form text from a diagnostic service."""
    if not isinstance(data, dict):
        raise ValueError()
    count, sources, countries = data['count'], data['sources'], data['countries']
    if not (type(count) is int and 0 <= count <= 256 and type(sources) is int
            and 0 <= sources <= 4 and bool(sources) == bool(count)
            and type(data['unknown']) is bool and type(data['non_public']) is bool
            and isinstance(countries, list) and len(countries) <= 256
            and all(isinstance(c, str) and re.fullmatch('[A-Z]{2}', c) for c in countries)):
        raise ValueError()
    failures = failed_sources(data)
    if not count:
        status, detail = 'unknown', '未取得解析器样本'
    elif data['non_public'] or 'CN' in countries:
        status, detail = 'warning', ' · '.join(label for flag, label in [
            ('CN' in countries, '观察到 CN 解析器'),
            (data['non_public'], '返回非公网解析器地址')] if flag)
    elif not countries or data['unknown']:
        status, detail = 'unknown', f'{count} 个解析器 · 归属未完全确认'
    else:
        regions = '、'.join(countries[:4]) + (' 等' if len(countries) > 4 else '')
        status = 'sample' if sources == len(SOURCES) else 'partial'
        detail = f'{count} 个解析器 · {regions}'
    detail += f' · {sources}/4 项有样本'
    if failures:
        detail += ' · ' + '，'.join(failures)
    return status, detail


async def sample_dns(port):
    process = None
    try:
        process = await asyncio.create_subprocess_exec(
            str(vpn_check.backend_path()), 'resolver-sample', '--port', str(port),
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL, limit=8192)
        line = await process.stdout.readline()
        if await process.wait() != 0:
            return 'unknown', '采样前置检查未通过'
        return dns_summary(json.loads(line))
    finally:
        if process is not None and process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()


class Monitor:
    def __init__(self):
        self.dns = None
        self.busy = False
        self.retry = False
        self.next_due = 0
        self.requested = False
        self.last_start = None
        self.peers = None
        self.exits = {}
        self.exit_change = None

    def note_exit(self, report):
        # The VPN check races several providers. Compare like with like.
        evidence = report.get('exit') or {}
        source, ip = evidence.get('source'), evidence.get('ip')
        if not report.get('ok') or not isinstance(source, str) or not isinstance(ip, str):
            return
        if source in self.exits and self.exits[source] != ip:
            self.exit_change = time.time()
            logger.info('出口监控 · 同一检测来源的公网 IP 已变化 · 新出口通过必检')
        self.exits[source] = ip

    async def check_peers(self, native, uid, gid, port):
        try:
            counts = await asyncio.to_thread(native.peers, uid, gid, port)
        except (OSError, ValueError):
            counts = None
        key = (counts is None, bool(counts and counts['other']), bool(counts and counts['partial']))
        if self.peers is None or self.peers[2] != key:
            if not counts:
                logger.warning('连接抽查 · 无法读取专用组连接')
            elif counts['other'] or counts['partial']:
                logger.warning('连接抽查 · 非网关对端=%d 未完整采样的进程=%d · 需核实',
                               counts['other'], counts['partial'])
            else:
                logger.info('连接抽查 · 专用组未观察到其他已连接对端')
        self.peers = time.monotonic(), counts, key

    def request(self):
        self.requested = True

    async def collect(self, gate, generation):
        # Cancel in-flight diagnostics on a revocation rather than leaving a
        # request queued in the local gateway until its next recovery.
        port = gate.server.sockets[0].getsockname()[1]
        task = asyncio.create_task(sample_dns(port))
        try:
            while True:
                done, _ = await asyncio.wait([task], timeout=0.25)
                if generation != gate.generation or not gate.permitted():
                    return None
                if done:
                    return task.result()
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def poll(self, gate):
        if not gate.permitted() or self.busy:
            return
        now, generation = time.monotonic(), gate.generation
        if self.dns and self.dns[0] != generation:
            self.dns = None
            self.retry = False
            self.next_due = 0
        if ((not self.requested and now < self.next_due)
                or (self.last_start is not None and now - self.last_start < RETRY)):
            return
        self.busy = True
        self.requested = False
        self.last_start = now
        try:
            sample = await asyncio.wait_for(self.collect(gate, generation), TIMEOUT)
            if sample is None:
                return
            status, detail = sample
        except asyncio.TimeoutError:
            status, detail = 'unknown', '采样超时'
        except (KeyError, ValueError, TypeError, OSError, RuntimeError):
            status, detail = 'unknown', '采样组件不可用或返回无效数据'
        finally:
            self.busy = False
        if generation != gate.generation or not gate.permitted():
            return
        self.retry = status != 'sample' and not self.retry
        delay = RETRY if self.retry else INTERVAL
        self.next_due = time.monotonic() + delay
        self.dns = generation, status, detail, time.time()
        logger.log(logging.INFO if status == 'sample' else logging.WARNING,
                   'DNS 监控 · %s · %d 秒后复查', detail, delay)

    async def run(self, gate):
        while True:
            await self.poll(gate)
            await asyncio.sleep(1)

    def snapshot(self, gate):
        now = time.monotonic()
        peers = self.peers[1] if self.peers and now - self.peers[0] < 3 * PEER_INTERVAL else None
        data = dict(peers=peers, exit_change=self.exit_change, busy=self.busy, requested=self.requested)
        if not gate.permitted():
            return dict(data, state='paused', detail='网关未放行 · 采样暂停')
        if not self.dns or self.dns[0] != gate.generation or now > self.next_due + TIMEOUT + 2:
            return dict(data, state='pending', detail='正在采样' if self.busy else '等待新样本')
        _, status, detail, stamp = self.dns
        return dict(data, state=status, detail=detail, checked=stamp, retry=self.retry)
