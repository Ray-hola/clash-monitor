"""Reconnectable console channel. Neither the PF watch nor TCP listeners belong to a UI."""
import asyncio
import contextlib
import ctypes
import fcntl
import json
import os
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import time

SCRIPT = Path(__file__).resolve().with_name('guard.py')
SOCKET = 'console-v1.sock'
LIB = ctypes.CDLL(None, use_errno=True)
clients = set()


def proc_path(pid):
    buf = ctypes.create_string_buffer(4096)
    if LIB.proc_pidpath(pid, buf, len(buf)) <= 0:
        raise PermissionError('无法确认控制通道身份')
    return Path(os.fsdecode(buf.value))


def argv(pid):
    # Darwin CTL_KERN / KERN_PROCARGS2. Do not read an environment into logs.
    mib = (ctypes.c_int * 3)(1, 49, pid)
    buf = ctypes.create_string_buffer(1024 * 1024)
    size = ctypes.c_size_t(len(buf))
    if LIB.sysctl(mib, 3, buf, ctypes.byref(size), None, 0):
        raise PermissionError('无法核对控制进程')
    data = buf.raw[:size.value]
    count, = struct.unpack_from('i', data)
    return data[4:].partition(b'\0')[2].lstrip(b'\0').split(b'\0', count)[:count]


def identify(sock, role):
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if (LIB.getpeereid(sock.fileno(), ctypes.byref(uid), ctypes.byref(gid))
            or uid.value != os.getuid() or gid.value != os.getgid() or gid.value == 60000 + uid.value):
        raise PermissionError('控制通道用户不匹配')
    pid = sock.getsockopt(0, 2)  # SOL_LOCAL / LOCAL_PEERPID
    if pid <= 1 or proc_path(pid) != proc_path(os.getpid()):
        raise PermissionError('控制程序身份不匹配')
    args = argv(pid)[1:]
    expected = [b'-IB', b'-u', os.fsencode(SCRIPT), role]
    if args not in (expected, expected + [b'--verify-isolation']):
        raise PermissionError('控制程序路径不匹配')
    if role == b'--attach':
        parent = int(subprocess.check_output(['/bin/ps', '-p', str(pid), '-o', 'ppid='], timeout=2))
        if proc_path(parent) != SCRIPT.parent.parent / 'MacOS/ClashForClaude':
            raise PermissionError('仅允许控制台连接')
    return pid


def publish(data):
    for writer in tuple(clients):
        try:
            if writer.is_closing() or writer.transport.get_write_buffer_size() > 256 * 1024:
                clients.discard(writer)
                writer.close()
            else:
                writer.write(data)
        except (OSError, RuntimeError):
            clients.discard(writer)


class Server:
    def __init__(self, support):
        self.commands = None
        self.path = support / SOCKET
        self.server = None
        self.connected = False
        self.sessions = set()

    async def accept(self, reader, writer):
        try:
            if len(self.sessions) >= 4:
                return
            self.sessions.add(writer)
            await asyncio.to_thread(identify, writer.get_extra_info('socket'), b'--attach')
            self.connected = True
            clients.add(writer)
            writer.write(b'{"event":"attached","protocol":1}\n')
            while True:
                line = await reader.readline()
                if not line:
                    return
                command = json.loads(line)
                if (not isinstance(command, dict) or not isinstance(command.get('action'), str)
                        or not all(isinstance(x, str) for x in command.values())):
                    return
                await self.commands.put((writer, command))
        except (OSError, ValueError, subprocess.SubprocessError, struct.error):
            pass
        finally:
            self.sessions.discard(writer)
            clients.discard(writer)
            writer.close()

    async def start(self):
        # Python 3.9 binds queues to the loop active at construction.
        self.commands = asyncio.Queue(64)
        # Called only after acquiring guard.lock. Never unlink a foreign entry.
        if os.path.lexists(self.path):
            mark = self.path.lstat()
            if not stat.S_ISSOCK(mark.st_mode) or mark.st_uid != os.getuid():
                raise PermissionError('控制通道目录异常')
            self.path.unlink()
        self.server = await asyncio.start_unix_server(self.accept, path=str(self.path), limit=4096)
        self.path.chmod(0o600)

    async def close(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.path.unlink(missing_ok=True)
        for writer in tuple(self.sessions):
            writer.close()


def connect(support):
    support.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = support.lstat()
    if (support.resolve(strict=True) != support or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or not stat.S_ISDIR(info.st_mode)):
        raise PermissionError('网关私有目录异常')
    path = support / SOCKET
    proc = None
    deadline = time.monotonic() + 10
    while True:
        link = socket.socket(socket.AF_UNIX)
        try:
            link.connect(str(path))
            identify(link, b'--service')
            return link
        except (FileNotFoundError, ConnectionRefusedError):
            link.close()
        except BaseException:
            link.close()
            raise
        if proc is None:
            # A legacy gateway also owns this lock. Never restart or replace it.
            fd = os.open(support / 'guard.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    pass
                else:
                    cmd = ['/usr/bin/python3', '-IB', '-u', str(SCRIPT), '--service']
                    if '--verify-isolation' in sys.argv:
                        cmd.append('--verify-isolation')
                    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, close_fds=True,
                                            start_new_session=True, cwd='/')
            finally:
                os.close(fd)
        if time.monotonic() >= deadline:
            raise TimeoutError('等待网关超时')
        time.sleep(0.08)


def attach(support):
    try:
        with connect(support) as link:
            while True:
                readable, _, _ = select.select([0, link], [], [])
                if link in readable:
                    data = link.recv(65536)
                    if not data:
                        return
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
                if 0 in readable:
                    data = os.read(0, 4096)
                    if not data:
                        return
                    link.sendall(data)
    except (OSError, ValueError, struct.error):
        with contextlib.suppress(OSError):
            print(json.dumps(dict(event='fatal', message='无法接入后台服务。若旧网关仍在运行，请在方便时完成首次切换。')), flush=True)
