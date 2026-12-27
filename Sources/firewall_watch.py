"""Read-only PF audit with a separate, session-scoped Claude snapshot worker."""
import asyncio
from contextlib import closing
import ctypes
import hashlib
import json
import math
import os
import pathlib
import pwd
import secrets
import select
import socket
import subprocess
import sys
import time

if __name__ == '__main__':
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from native_status import native
import santa_policy
import claude_updates

INTERVAL = 0.75
LEASE = 2.5
RECHECK_LIMIT = 0.20
EXIT_WAIT_LIMIT = 0.12

# Keep these stages in sync with enum ps_result in status.c. They are
# diagnostic only. The single positive result requests a pause, never access.
PS_FAILURES = {
    -1: '进程标识无效', -2: '进程路径已不可读', -3: '非系统 /bin/ps',
    -4: '无法确认父进程', -5: 'Claude 两级父进程路径或身份不符',
    -6: '无法再次读取进程', -7: '进程启动时间、父进程或身份变化',
    -8: '两级父进程与原快照不一致',
}


def now():
    # System Python 3.9 on macOS uses a per-process origin for time.monotonic().
    # The worker and the gateway must compare samples on the same system clock.
    return time.clock_gettime(time.CLOCK_MONOTONIC)


def peer_uid(sock):
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if ctypes.CDLL(None).getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
        raise ValueError('无法确认防火墙监测通道身份')
    return uid.value


def endpoint(token):
    if len(token) != 32 or any(c not in '0123456789abcdef' for c in token):
        raise ValueError('防火墙监测会话标识无效')
    return pathlib.Path('/private/tmp', 'clash-monitor-' + token, 'audit.sock')


class Receiver:
    """One use only. Never trust a status file writable by a local application."""
    def __init__(self):
        self.token = secrets.token_hex(16)
        self.path = endpoint(self.token)
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.setblocking(False)

    def __enter__(self):
        self.path.parent.mkdir(mode=0o700)
        try:
            self.listener.bind(str(self.path))
            self.listener.listen(1)
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        self.listener.close()
        self.path.unlink(missing_ok=True)
        self.path.parent.rmdir()

    async def connect(self):
        conn, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_accept(self.listener), 3)
        try:
            if peer_uid(conn) != 0:
                raise ValueError('防火墙监测助手不是系统管理员')
            return await asyncio.open_unix_connection(sock=conn, limit=4096)
        except BaseException:
            conn.close()
            raise


def signature(anchor):
    def read(*args):
        p = subprocess.run(['/sbin/pfctl', *args], text=True, capture_output=True, timeout=1)
        if p.returncode:
            raise ValueError('PF 状态查询失败 ' + ' '.join(args))
        return p.stdout

    if 'Status: Enabled' not in read('-s', 'info'):
        raise ValueError('系统防火墙 PF 已关闭')
    parent = read('-sr')
    if 'anchor "com.apple/*"' not in parent or any(
            line.startswith(('pass ', 'block ')) for line in parent.splitlines()):
        raise ValueError('PF 顶层规则或系统锚点异常')
    rules = read('-a', anchor, '-sr')
    if not rules.strip():
        raise ValueError('专用防火墙锚点已清空')
    return [hashlib.sha256(part.encode()).hexdigest() for part in (parent, rules)]


def verify(anchor, expected):
    parent, rules = signature(anchor)
    if parent != expected[0]:
        raise ValueError('PF 顶层规则已变化')
    if rules != expected[1]:
        raise ValueError('专用防火墙规则已变化')


class RecheckPS(ValueError):
    """A single authenticated setuid sample requires a fresh, clean audit."""

    def __init__(self, reason, pid):
        super().__init__(reason)
        self.pid = pid


def wait_for_exit(pid, started):
    # Reserve the rest of the original 200 ms for a complete PF + tree audit.
    # An exit notification only wakes the sampler. It never grants permission.
    remaining = started + EXIT_WAIT_LIMIT - now()
    if remaining <= 0:
        return
    try:
        event = select.kevent(pid, filter=select.KQ_FILTER_PROC,
                              flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT,
                              fflags=select.KQ_NOTE_EXIT)
        with closing(select.kqueue()) as queue:
            queue.control([event], 1, remaining)
    except (OSError, AttributeError):
        # Already gone or unable to watch. Resample immediately, fail closed
        # if identity still differs. No unverified data is treated as clean.
        return


class ProcessTree:
    def __init__(self, uid, gid):
        self.uid, self.gid = uid, gid
        self.known = {}

    def inspect(self):
        if native is not None:
            rows, evidence = native.audit_processes(self.uid, self.gid)
            return self.check_records(rows, evidence)
        rows = subprocess.check_output(
            ['/bin/ps', '-axww', '-o', 'pid=,ppid=,uid=,ruid=,gid=,rgid=,stat=,lstart='],
            text=True, timeout=1, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
        return self.check(rows)

    def check(self, rows):
        return self.check_records(self.parse(rows))

    @staticmethod
    def parse(rows):
        for line in rows.splitlines():
            fields = line.split(None, 7)
            if not fields:
                continue
            if len(fields) != 8:
                raise ValueError('进程身份快照不完整')
            if 'Z' in fields[6]:
                continue
            pid, parent, uid, ruid, gid, rgid = map(int, fields[:6])
            yield pid, parent, uid, ruid, gid, rgid, fields[7]

    def check_records(self, rows, evidence=None):
        processes, children, pending = {}, {}, []
        for pid, parent, uid, ruid, gid, rgid, born in rows:
            if pid in processes:
                raise ValueError('进程身份快照含重复 PID')
            processes[pid] = (born, parent, uid, ruid, gid, rgid)
            children.setdefault(parent, []).append(pid)
            if self.gid in (gid, rgid) or self.known.get(pid) == born:
                pending.append(pid)
        if not processes:
            raise ValueError('进程身份快照为空')
        # Retain reparented descendants, but never attach a reused PID by number alone.
        tracked = {}
        failures = []
        while pending:
            pid = pending.pop()
            if pid in tracked:
                continue
            born, parent, uid, ruid, gid, rgid = processes[pid]
            tracked[pid] = born
            pending.extend(children.get(pid, ()))
            if (uid, ruid, gid, rgid) != (self.uid, self.uid, self.gid, self.gid):
                failures.append(pid)
        self.known = tracked
        if failures:
            pid = failures[0]
            born, parent, uid, ruid, gid, rgid = processes[pid]
            reason = f'受保护进程身份异常 pid={pid} uid={uid}/{ruid} gid={gid}/{rgid} ppid={parent}'
            if len(failures) != 1:
                raise ValueError(f'{reason} · 同时出现 {len(failures)} 个异常进程')
            if (uid, ruid, gid, rgid) != (0, self.uid, self.gid, self.gid):
                raise ValueError(reason + ' · 用户或专用组不符')
            if children.get(pid) or parent not in tracked:
                raise ValueError(reason + ' · 存在下级进程或父进程不在保护范围')
            if native is None or type(born) is not int or born <= 0:
                raise ValueError(reason + ' · 缺少原生身份核验')
            if evidence is None:
                status = native.confirm_ps(pid, born, parent, self.uid, self.gid)
            else:
                status = evidence.get((pid, parent, uid, ruid, gid, rgid, born))
            if status != 1:
                raise ValueError(reason + ' · ' + PS_FAILURES.get(status, '缺少当前快照的系统 ps 证据'))
            raise RecheckPS(reason + ' · 已核实 Claude 辅助程序调用系统 ps', pid)
        return len(tracked)


def start(uid, owner, token, expected):
    from managed_mihomo import gateway_identity
    if not owner or not gateway_identity(owner, uid):
        raise ValueError('无法确认防火墙监测所属网关')
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(2)
        channel.connect(str(endpoint(token)))
        # Darwin SOL_LOCAL / LOCAL_PEERPID. Bind this watcher to this guard only.
        if peer_uid(channel) != uid or channel.getsockopt(0, 2) != owner:
            raise ValueError('防火墙监测通道不属于当前网关')
        subprocess.Popen(['/usr/bin/python3', '-I', str(pathlib.Path(__file__).resolve()),
                          str(uid), *expected], stdin=channel, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


def serve(channel, uid, expected):
    tree = ProcessTree(uid, 60000 + uid)
    santa = santa_policy.Auditor(uid)
    updates = None
    if os.geteuid() == 0 and santa_policy.configured(uid):
        updates = claude_updates.Monitor(uid, pathlib.Path(pwd.getpwuid(uid).pw_dir))
        updates.start()
    channel.settimeout(LEASE)
    rechecking = False
    while True:
        started = now()
        try:
            verify(f'com.apple/clashforclaude-{uid}', expected)
            sample = dict(ok=True, count=tree.inspect())
            if rechecking and recheck_pid in tree.known:
                raise ValueError(f'系统 ps 复核时原进程仍在保护组中 pid={recheck_pid}')
        except RecheckPS as e:
            recheck_pid = e.pid
            reason = f'{e} · 系统 ps 复核仍异常' if rechecking else str(e)
            sample = dict(ok=False, reason=reason, recheck_ps=not rechecking)
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            sample = dict(ok=False, reason=str(e)[:250])
        sample['santa'] = santa.sample()
        if updates:
            valid_policy = sample['ok'] and (sample['santa'] or {}).get('ok')
            updates.lease = time.monotonic() + LEASE if valid_policy else 0
            sample['updates'] = updates.result
        sample['checked'] = started
        channel.sendall(json.dumps(sample).encode() + b'\n')
        rechecking = sample.get('recheck_ps', False)
        if rechecking:
            wait_for_exit(recheck_pid, started)
        else:
            time.sleep(max(0, INTERVAL - (now() - started)))


def valid(sample, now):
    if not isinstance(sample, dict) or type(sample.get('ok')) is not bool:
        raise ValueError('防火墙监测数据格式异常')
    stamp = sample.get('checked')
    return (type(stamp) in (float, int) and math.isfinite(stamp)
            and 0 <= now - stamp < LEASE)


if __name__ == '__main__':
    if os.geteuid() != 0 or len(sys.argv) != 4:
        sys.exit(1)
    with socket.socket(fileno=0) as connection:
        serve(connection, int(sys.argv[1]), sys.argv[2:])
