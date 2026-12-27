"""User-only Claude Code launcher. No shell, command logging, or direct fallback."""
import contextlib
import ctypes
import fcntl
import json
import os
import pathlib
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import threading

HERE = pathlib.Path(__file__).resolve().parent
if __name__ == '__main__':
    sys.path.insert(0, str(HERE))
import vpn_check
import claude_runtime
from claude_binding import Binding

HOME = pathlib.Path.home()
SUPPORT = HOME / 'Library/Application Support/ClashForClaude'
SIGNATURE = claude_runtime.requirement(claude_runtime.CLI)
MAX_REQUEST = 1024 * 1024
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
UNAVAILABLE = '请打开 Clash Monitor，启用系统保护并等待检测通过。未启动 Claude Code。'


class Refused(Exception):
    pass


def candidates(path):
    binding = Binding(HOME, SUPPORT)
    if binding.requested():
        binding.check()
        # Both public names now lead to the gateway. Follow the original npm
        # link across updates and never silently switch to Desktop or PATH.
        yield binding.binary()
        return
    installed = shutil.which('claude', path=path)
    if installed and os.path.isabs(installed):
        yield pathlib.Path(installed)
    for prefix in (HOME / '.local', HOME / 'homebrew', pathlib.Path('/opt/homebrew'), pathlib.Path('/usr/local')):
        yield prefix / 'bin/claude'
    desktop = HOME / 'Library/Application Support/Claude/claude-code'
    versions = [p for p in desktop.glob('*') if re.fullmatch(r'\d+\.\d+\.\d+', p.name)]
    for version in sorted(versions, key=lambda p: tuple(map(int, p.name.split('.'))), reverse=True):
        yield from version.glob('*/claude.app/Contents/MacOS/claude')


def executable(path, *, source=None):
    seen = set()
    for item in (source,) if source is not None else candidates(path):
        try:
            binary = item.resolve(strict=True)
            if binary in seen or not binary.is_file() or not os.access(binary, os.X_OK):
                continue
            seen.add(binary)
            before = claude_runtime.fingerprint(binary)
            verified = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=' + SIGNATURE,
                                       str(binary)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            if verified.returncode == 0:
                if before != claude_runtime.fingerprint(binary):
                    raise Refused('Claude Code 验证期间发生更新，已拒绝启动')
                return str(binary)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            continue
    raise Refused('未找到通过 Anthropic 签名验证的原生 Claude Code，请安装官方 CLI。')


def select_command(path, args):
    # A custom entry must pass the same checks as the managed copy. Never
    # interpret CLI arguments as shell commands or fall back to another version.
    if args[:1] != ['--cm-executable']:
        return executable(path), args
    if len(args) < 2 or not os.path.isabs(args[1]):
        raise Refused('--cm-executable 需要 Claude Code 原生程序的绝对路径')
    return executable('', source=pathlib.Path(args[1])), args[2:]


def require_group():
    uid = os.getuid()
    gid = 60000 + uid
    if uid == 0 or (os.geteuid(), os.getgid(), os.getegid()) != (uid, gid, gid):
        raise Refused('Claude Code 进程身份不符合保护要求')


def check_peer(channel, pid=None, protected=False):
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if (ctypes.CDLL(None).getpeereid(channel.fileno(), ctypes.byref(uid), ctypes.byref(gid))
            or uid.value != os.getuid() or (protected and gid.value != 60000 + uid.value)
            or (pid is not None and channel.getsockopt(0, 2) != pid)):
        raise Refused('无法验证本地网关或启动器身份')


def receive(channel, limit=4096):
    with channel.makefile('rb') as stream:
        line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b'\n'):
        raise Refused(UNAVAILABLE)
    return json.loads(line)


def send(channel, **data):
    channel.sendall(json.dumps(data).encode() + b'\n')


def endpoint(pid):
    return str(SUPPORT / f'code-{pid}.sock')


@contextlib.contextmanager
def panel(message, owner=None):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(4)
        channel.connect(str(SUPPORT / 'proxy-panel.sock'))
        check_peer(channel, owner)
        channel.sendall(message + b'\n')
        yield channel


def serve(owner, port):
    """Entered only AFTER launchctl asuser, group reset and irreversible uid drop."""
    require_group()
    pid = os.getpid()
    path = endpoint(pid)
    os.chdir(HOME)
    # Cache repairs run independently. A partial Desktop download must not
    # prevent unrelated, already verified CLI versions from starting.
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(path)
        try:
            os.chmod(path, 0o600)
            listener.listen(8)
            with panel(b'code-listen', owner) as lifetime:
                while lifetime not in select.select([lifetime, listener], [], [])[0]:
                    with listener.accept()[0] as client:
                        try:
                            check_peer(client)
                            # Fresh interpreter for each session. No user data passes
                            # through the gateway, its log, or the admin helper.
                            subprocess.Popen(['/usr/bin/python3', '-I', '-B', str(HERE / 'claude_cli.py'),
                                              str(owner), str(pid), str(port)], stdin=client,
                                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        except (OSError, Refused):
                            continue
        finally:
            os.unlink(path)


def forward_signals(channel, child):
    try:
        while True:
            data = channel.recv(1)
            if not data:
                break
            if data[0] in SIGNALS and child.poll() is None:
                os.killpg(child.pid, data[0])
    except OSError:
        pass
    if child.poll() is None:
        with contextlib.suppress(OSError):
            os.killpg(child.pid, signal.SIGHUP)


def claim_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def session(channel, owner, launcher, port):
    require_group()
    check_peer(channel)
    channel.settimeout(8)
    marker, fds, flags, _ = socket.recv_fds(channel, 1, 3)
    try:
        if marker != b'C' or len(fds) != 3 or flags & socket.MSG_CTRUNC:
            raise Refused('无法接入终端')
        for fd in fds:
            os.set_inheritable(fd, False)
            if stat.S_ISSOCK(os.fstat(fd).st_mode):
                # asyncio and terminal hosts may use a local socketpair as a pipe.
                with socket.socket(fileno=os.dup(fd)) as stream:
                    if stream.family != socket.AF_UNIX:
                        raise Refused('不接受网络套接字作为标准输入或输出')
        request = receive(channel, MAX_REQUEST)
        cwd, args, env = request['cwd'], request['args'], request['env']
        mask = request.get('mask', 0o077)
        if (not isinstance(cwd, str) or not os.path.isabs(cwd)
                or type(mask) is not int or not 0 <= mask <= 0o777
                or not isinstance(args, list) or not all(isinstance(a, str) for a in args)
                or not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values())):
            raise Refused('终端请求格式无效')
        binary, args = select_command(env.get('PATH', ''), args)
        env = vpn_check.application_environment(env, port)
        env['HOME'] = str(HOME)
        with claude_runtime.cli_snapshot(binary) as binary:
            version = claude_runtime.fingerprint(binary)
            # Confirm the live gate *after* signature validation, immediately before exec.
            with panel(f'code-start {launcher}'.encode(), owner) as lease:
                status = receive(lease)
                if not status.get('ok') or (status.get('pid'), status.get('port')) != (launcher, port):
                    raise Refused(UNAVAILABLE)
                if version != claude_runtime.fingerprint(binary):
                    raise Refused('Claude Code 启动前发生更新，已拒绝启动')
                channel.settimeout(None)
                child = subprocess.Popen([binary, *args], env=env, cwd=cwd, stdin=fds[0],
                                         stdout=fds[1], stderr=fds[2], start_new_session=True, umask=mask,
                                         preexec_fn=claim_terminal if request.get('pty') else None)
                for fd in fds:
                    os.close(fd)
                fds.clear()
                threading.Thread(target=forward_signals, args=(channel, child), daemon=True).start()
                result = child.wait()
                send(channel, exit=result if result >= 0 else 128 - result)
    finally:
        for fd in fds:
            os.close(fd)


def worker(owner, launcher, port):
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    with socket.socket(fileno=0) as channel:
        try:
            session(channel, owner, launcher, port)
        except (KeyError, TypeError, ValueError, OSError, Refused, subprocess.SubprocessError) as exc:
            # OS errors may contain private paths or arguments.
            error = str(exc) if isinstance(exc, Refused) else f'启动失败 ({type(exc).__name__})'
            with contextlib.suppress(OSError):
                send(channel, error=error)


if __name__ == '__main__':
    worker(*map(int, sys.argv[1:]))
