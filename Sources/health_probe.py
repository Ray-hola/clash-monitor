"""One serialized, bounded RPC stream to the native TLS health worker."""
import asyncio
import contextlib
import json
import logging
from typing import NamedTuple
import vpn_check


def rpc_timeout(port):
    return 9 if port == 17893 else 5


class ProxyFailure(NamedTuple):
    reason: str
    detail: str
    tls_timeout: bool = False
    request_timeout: bool = False

    @property
    def retryable(self):
        return self.tls_timeout or self.request_timeout


class HealthProbe:
    def __init__(self, executable=None):
        self.executable = executable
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

    async def probe(self, port, retry=False, generation=None):
        session = (port, generation)
        timeout = max(8 if retry else 0, rpc_timeout(port))
        try:
            if self.session != session or self.process is None or self.process.returncode is not None:
                await self.close()
                executable = self.executable or (str(vpn_check.backend_path()),)
                self.process = await asyncio.create_subprocess_exec(
                    *executable, 'health', '--port', str(port),
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, limit=8192)
                self.session = session
                logging.getLogger('cfc.gateway').info(
                    '原生健康检测连接池已启动 · pid=%d upstream=127.0.0.1:%d generation=%s',
                    self.process.pid, port, generation)
            process = self.process
            async def exchange():
                process.stdin.write(b'retry\n' if retry else b'probe\n')
                await process.stdin.drain()
                return await process.stdout.readline()
            line = await asyncio.wait_for(exchange(), timeout)
            report = json.loads(line)
            kind, ok, status = report['kind'], report['ok'], report['status']
            if type(ok) is not bool or type(status) is not int:
                raise ValueError('检测协议无效')
            if ok and kind == 'ok' and status == 200:
                return None
            if ok:
                raise ValueError('检测成功条件不完整')
            detail = f'native_health kind={kind} http={status} elapsed_ms={report.get("elapsed_ms", 0)}'
            if isinstance(report.get('detail'), str):
                detail += ' · ' + report['detail'][:600]
            if kind == 'timeout':
                return ProxyFailure('HTTPS 健康探测暂时超时', detail, request_timeout=True)
            if kind not in ('connection', 'http_status', 'oversize'):
                raise ValueError('未知检测结果')
            return ProxyFailure('HTTPS 健康探测失败', detail)
        except asyncio.CancelledError:
            await self.close()
            raise
        except asyncio.TimeoutError:
            await self.close()
            return ProxyFailure('健康检测组件响应超时', f'RPC 超过 {timeout} 秒', request_timeout=True)
        except (OSError, ValueError, KeyError, TypeError, ConnectionError):
            await self.close()
            return ProxyFailure('健康检测组件不可用或结果无效', '原生检测进程或协议失败')
