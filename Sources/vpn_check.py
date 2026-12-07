#!/usr/bin/python3
"""Clash adaptation of the user's VPN checks. Read-only, no API keys or live calls."""
import asyncio
import json
import os
import pathlib
import re
import time

LEASE = 45.0
INTERVAL = 15.0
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
        if not isinstance(report, dict) or report.get('backend') != 'rust' or type(report.get('ok')) is not bool:
            raise ValueError('检测协议无效')
        if report['ok']:
            checks = report.get('checks', [])
            scope_key = 'scope' if scoped else 'tun'
            if (process.returncode != 0 or len(checks) != 5
                or {entry.get('key') for entry in checks} != {scope_key, 'dns', 'api_route', 'exit', 'proxy'}
                or not all(entry.get('ok') is True for entry in checks)):
                raise ValueError('五项必检结果不完整')
        return report
    except (OSError, ValueError, TypeError, KeyError, AttributeError, asyncio.TimeoutError):
        return failure('Rust 检测组件不可用、超时或结果无效，保持阻断')
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.wait()
