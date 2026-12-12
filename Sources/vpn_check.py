#!/usr/bin/python3
"""Clash adaptation of the user's VPN checks. Read-only, no API keys or live calls."""
import asyncio
import contextlib
import json
import logging
import math
import os
import pathlib
import re
import time

LEASE = 45.0
INTERVAL = 8.0
RETRY_INTERVAL = 1.0
MAX_ATTEMPTS = 2
RPC_TIMEOUT = 13.0
PROXY_KEYS = ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy')


def application_environment(source, port):
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('无效的网关端口')
    env = {key: value for key, value in source.items() if not key.lower().endswith('_proxy')}
    proxy = 'http://127.0.0.1:%d' % port
    env.update({key: proxy for key in PROXY_KEYS})
    env.update(NO_PROXY='', no_proxy='')
    return env


def failure(reason):
    return dict(ok=False, checks=[], exit={}, checked_at=time.time(), reason=reason, backend='rust')


def backend_path():
    resources = pathlib.Path(__file__).resolve().parent
    embedded = resources.parent / 'MacOS/cfc-checks'
    if resources.name == 'Resources':
        return embedded
    return resources.parent / 'checks-rs/target/release/cfc-checks'


def retryable(report):
    """Only a complete report with exit unavailable and four passing checks."""
    checks = report.get('checks', [])
    if not isinstance(checks, list) or not all(isinstance(item, dict) for item in checks):
        return False
    return (report.get('ok') is False and report.get('retryable') is True
            and len(checks) == 5
            and {item.get('key') for item in checks} in (
                {'tun', 'dns', 'api_route', 'exit', 'proxy'},
                {'scope', 'dns', 'api_route', 'exit', 'proxy'})
            and all(type(item.get('ok')) is bool for item in checks)
            and all(item['ok'] is (item['key'] != 'exit') for item in checks)
            and isinstance(report.get('exit'), dict)
            and report['exit'].get('ok') is False
            and report['exit'].get('state') == 'unavailable')


class ReportError(ValueError):
    """Only fixed local descriptions are safe to include in the gateway log."""


def validate_report(report, device, returncode=0):
    if not isinstance(report, dict) or report.get('backend') != 'rust' or type(report.get('ok')) is not bool:
        raise ReportError('检测协议无效')
    checks = report.get('checks', [])
    if not isinstance(checks, list) or not all(isinstance(item, dict) for item in checks):
        raise ReportError('必检结果无效')
    expected = {'scope' if device == 'app-only' else 'tun', 'dns', 'api_route', 'exit', 'proxy'}
    if report['ok'] or report.get('retryable') is True:
        if report.get('device') != device:
            raise ReportError('必检结果与当前网络设备不一致')
        if len(checks) != 5 or {entry.get('key') for entry in checks} != expected:
            raise ReportError('五项必检结果不完整')
        if report['ok']:
            if (returncode != 0 or report.get('retryable') is not False
                    or not all(entry.get('ok') is True for entry in checks)):
                raise ReportError('五项必检未全部通过或重试标记冲突')
            evidence = report.get('exit')
            if (not isinstance(evidence, dict) or evidence.get('state') != 'safe'
                    or evidence.get('ok') is not True
                    or not all(isinstance(evidence.get(k), str) and evidence[k].strip()
                               for k in ('ip', 'country'))):
                raise ReportError('出口明细缺失或与必检通过结果冲突')
        elif not retryable(report):
            raise ReportError('暂时失败分类无效')
    return report


class ExitBackoff:
    # Lives in the gateway, not in a connection pool discarded on path changes.
    def __init__(self):
        self.limited = {}

    def schedule(self):
        now = time.monotonic()
        return {name: math.ceil(until - now) for name, (_, until) in self.limited.items()
                if until > now}

    def observe(self, report):
        for item in report.get('exit', {}).get('diagnostics', []):
            name = item.get('source')
            if name not in ('Mullvad', 'Cloudflare (Claude)', 'IPinfo'):
                continue
            if item.get('kind') == 'http_status' and item.get('http') == 429:
                strikes = min(5, self.limited.get(name, (0, 0))[0] + 1)
                hint = item.get('retry_after')
                delay = min(900, max(60 * 2 ** (strikes - 1), hint if type(hint) is int else 0))
                self.limited[name] = strikes, time.monotonic() + delay
                logging.getLogger('cfc.gateway').info(
                    '出口来源限流 · source=%s http=429 backoff=%ds strike=%d', name, delay, strikes)
            elif item.get('kind') == 'verified_response':
                self.limited.pop(name, None)


class VPNProbe:
    """One native client pool per protection/path generation; serialized RPC only."""
    def __init__(self, executable=None):
        self.executable = executable
        self.backoff = ExitBackoff()
        self.retry_session = None
        self.process = None
        self.session = None

    async def close(self):
        process, self.process = self.process, None
        self.session = None
        if process is not None:
            if process.stdin:
                process.stdin.close()
            if process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
            await process.wait()

    async def probe(self, device, port, generation=None, env=None):
        if not (device == 'app-only' or re.fullmatch(r'utun\d+', device or '')):
            return failure('无法确认应用网络隔离或专用代理入口')
        try:
            effective = application_environment(os.environ, port) if env is None else env
            session = (device, port, generation)
            payload = json.dumps(dict(exit_cooldowns=self.backoff.schedule(),
                                      retry_exit=(self.retry_session == session),
                                      proxy_env={k: v for k, v in effective.items()
                                                 if k.lower().endswith('_proxy')})).encode() + b'\n'
            if len(payload) > 8192:
                raise ValueError('代理配置过大')
            if self.session != session or self.process is None or self.process.returncode is not None:
                await self.close()
                executable = self.executable or (str(backend_path()),)
                self.process = await asyncio.create_subprocess_exec(
                    *executable, 'vpn-serve', '--port', str(port), '--device', device,
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, limit=262144)
                self.session = session
                logging.getLogger('cfc.gateway').info('出口检测连接池已启动 · pid=%d generation=%s',
                                                    self.process.pid, generation)
            process = self.process
            async def exchange():
                process.stdin.write(payload)
                await process.stdin.drain()
                return await process.stdout.readline()
            line = await asyncio.wait_for(exchange(), RPC_TIMEOUT)
            if len(line) > 262144:
                raise ValueError('检测输出过大')
            report = validate_report(json.loads(line), device)
            self.retry_session = session if retryable(report) else None
            self.backoff.observe(report)
            return report
        except asyncio.CancelledError:
            await self.close()
            raise
        except ReportError as error:
            await self.close()
            return failure(f'{error}，保持阻断')
        except (OSError, ValueError, TypeError, KeyError, AttributeError, asyncio.TimeoutError) as error:
            await self.close()
            return failure('出口检测组件或本地必检不可确认，保持阻断（%s）' % type(error).__name__)


async def bounded_check(device, gateway_port, upstream_port=7893, env=None):
    scoped = device == 'app-only'
    if not scoped and (not re.fullmatch(r'utun\d+', device or '') or upstream_port != 7893):
        return failure('无法确认应用网络隔离或专用代理入口')
    process = None
    try:
        effective = application_environment(os.environ, gateway_port) if env is None else env
        # Only proxy settings cross the process boundary. Never serialize other environment values.
        payload = json.dumps(dict(proxy_env={k: v for k, v in effective.items()
                                            if k.lower().endswith('_proxy')})).encode()
        if len(payload) > 8192:
            return failure('代理配置过大，保持阻断')
        process = await asyncio.create_subprocess_exec(str(backend_path()), 'vpn', '--port', str(gateway_port),
            '--device', device, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL)
        output, _ = await asyncio.wait_for(process.communicate(payload), 23)
        if len(output) > 262144:
            raise ValueError('检测输出过大')
        report = json.loads(output)
        return validate_report(report, device, process.returncode)
    except ReportError as error:
        return failure(f'{error}，保持阻断')
    except (OSError, ValueError, TypeError, KeyError, AttributeError, asyncio.TimeoutError):
        return failure('Rust 检测组件不可用、超时或结果无效，保持阻断')
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
