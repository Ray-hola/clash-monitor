"""Check Claude downloads after dropping privileges, before entering the live gateway."""
import contextlib
import ctypes
import claude_published
import fcntl
import santa_policy
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

TEAM = 'Q6L2SF6YDW'
CLI = 'com.anthropic.claude-code'
DESKTOP = 'com.anthropic.claudefordesktop'
MAIN = Path('Claude.app/Contents/MacOS/Claude')


def restricted(folder, uid):
    try:
        info = folder.lstat()
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == 60000 + uid
            and stat.S_IMODE(info.st_mode) == 0o770)


def requirement(identity):
    return f'anchor apple generic and certificate leaf[subject.OU] = "{TEAM}" and identifier "{identity}"'


def verify(path, identity):
    args = ['/usr/bin/codesign', '--verify', '--strict']
    if identity == DESKTOP:
        args.append('--deep')
    result = subprocess.run([*args, '-R=' + requirement(identity), str(path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
    if result.returncode:
        raise ValueError('Claude 副本未通过 Anthropic 签名与标识验证，已拒绝启动')


def fingerprint(path):
    info = Path(path).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError('拒绝重定向或具有特殊权限的 Claude 可执行文件')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def verify_desktop(binary):
    app = binary.parents[2]
    if binary != app.parent / MAIN or binary.resolve(strict=True) != binary:
        raise ValueError('Claude Desktop 主程序路径异常')
    before = fingerprint(binary)
    verify(app, DESKTOP)
    if before != fingerprint(binary):
        raise ValueError('Claude Desktop 验证期间发生更新，已拒绝启动')


def protected_directory():
    uid = os.getuid()
    if santa_policy.configured(uid):
        folder = santa_policy.validate_root(uid)
    else:
        folder = Path.home() / 'Library/Application Support/Claude/claude-code'
        if not restricted(folder, uid):
            return None
    gid = 60000 + uid
    if (folder.resolve(strict=True) != folder or not uid or
            (os.geteuid(), os.getgid(), os.getegid()) != (uid, gid, gid)):
        raise ValueError('Claude 专用执行目录或进程身份异常，已拒绝启动')
    return folder


@contextlib.contextmanager
def cli_snapshot(binary):
    # A custom download may be atomically replaced by an ordinary updater.
    # Snapshot it under the protected root, retaining the complete bundle if
    # its signature seals Info.plist. Never run a stale or failed snapshot.
    directory = protected_directory()
    source = Path(binary)
    if directory is None:
        yield binary
        return
    managed_native = source == Path.home() / claude_published.NATIVE
    installed = claude_published.lookup(source, os.getuid(), wait=10 if managed_native else 0)
    if installed is not None:
        verify(installed, CLI)
        yield str(installed)
        return
    with tempfile.TemporaryDirectory(prefix='.cm-download-', dir=directory) as stage:
        if source.parts[-3:-1] == ('Contents', 'MacOS') and source.parents[2].suffix == '.app':
            bundle = source.parents[2]
            target = Path(stage) / 'claude.app' / source.relative_to(bundle)
            command = ['/bin/cp', '-cRP', str(bundle), str(Path(stage) / 'claude.app')]
        else:
            target = Path(stage) / 'claude'
            command = ['/bin/cp', '-c', str(source), str(target)]
        subprocess.run(command, check=True, timeout=25, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if target.resolve(strict=True) != target or not os.access(target, os.X_OK):
            raise ValueError('Claude Code 副本路径异常')
        fingerprint(target)
        verify(target, CLI)
        yield str(target)


def _swap(left, right):
    rename = ctypes.CDLL(None, use_errno=True).renamex_np
    rename.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
    if rename(os.fsencode(left), os.fsencode(right), 2):  # RENAME_SWAP
        raise OSError(ctypes.get_errno(), '无法原子切换 Claude 目录')


def _bind_cache(cache, target, restore=False):
    # Desktop execs its own downloaded CLI directly. Only the private runtime
    # is eligible under Santa. Keep the *same* directory and all future updates
    # there. The exchange exposes no intermediate writable allowlisted path.
    if cache.parent.resolve(strict=True) != cache.parent:
        raise ValueError('Claude 数据目录路径异常')
    if cache.is_symlink():
        if os.readlink(cache) != str(target) or target.is_symlink() or not target.is_dir():
            raise ValueError('Claude Code 下载目录已重定向，未覆盖')
        if restore:
            _swap(cache, target)
            if target.is_symlink() and os.readlink(target) == str(target):
                target.unlink()
        return
    if restore or os.path.lexists(target):
        raise ValueError('Claude Code 下载目录与原位置不匹配，已保留两处内容')
    if not os.path.lexists(cache):
        cache.mkdir(mode=0o700)
    info = cache.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o022 or info.st_dev != target.parent.stat().st_dev):
        raise ValueError('Claude Code 下载目录权限或磁盘异常')
    for item in cache.iterdir():
        if item.is_symlink() or not (
            (item.is_file() and item.name in ('.DS_Store', 'exec-kill-invalidations.json'))
            or (item.is_dir() and re.fullmatch(r'\d+\.\d+\.\d+', item.name))
        ):
            raise ValueError('Claude Code 下载目录含未识别的内容，未移动')
    target.symlink_to(target)
    try:
        if not os.path.samestat(cache.lstat(), info):
            raise ValueError('Claude Code 下载目录已变化')
        _swap(cache, target)
        if (not os.path.samestat(target.lstat(), info) or not cache.is_symlink()
                or os.readlink(cache) != str(target)):
            raise ValueError('Claude Code 下载目录核对失败，请检查两处内容')
    finally:
        if target.is_symlink() and os.readlink(target) == str(target):
            target.unlink()


def bind_desktop_cache(*, restore=False):
    root = protected_directory()
    if root != santa_policy.root(os.getuid()):
        raise ValueError('未进入 Santa 专用执行目录')
    parent = Path.home() / 'Library/Application Support/Claude'
    if not restore:
        parent.mkdir(mode=0o700, exist_ok=True)
    if parent.stat().st_uid != os.getuid() or parent.resolve(strict=True) != parent:
        raise ValueError('Claude 数据目录身份异常')
    if restore:
        claude_published.link_bundles(root / 'desktop-code', os.getuid(), restore=True)
    _bind_cache(parent / 'claude-code', root / 'desktop-code', restore)
    if not restore:
        claude_published.link_bundles(root / 'desktop-code', os.getuid())


def stage_desktop(binary):
    support = Path.home() / 'Library/Application Support/ClashForClaude'
    managed = os.path.lexists(support / 'DesktopUpdates/current')
    if managed:
        # The verified archive and protected copy are self-contained. Never
        # switch back to an arbitrary external .app if Santa disappears.
        binary = None
    if not santa_policy.configured(os.getuid()):
        if managed or binary is None:
            raise ValueError('受管 Claude Desktop 需要 Santa 启动保护')
        verify_desktop(binary)
        return binary
    directory = protected_directory()
    if directory != santa_policy.root(os.getuid()):
        raise ValueError('Santa 启动目录已变化')
    import desktop_update
    # native_source verifies the exact selected app before the copy. Existing
    # protected installations are independent of any other downloaded copy.
    # This function runs only after the irreversible identity drop. Work on
    # an APFS clone, retaining all signatures, bundle assets and quarantine.
    with (directory / '.desktop-lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix='update-', dir=directory) as temp:
            stage = Path(temp)
            copy = stage / 'Claude.app'
            installed = binary.parents[2] if binary is not None else None
            with desktop_update.native_source(installed, directory, support) as selected:
                if selected == directory / 'Claude.app':
                    # source() already verified this exact, protected bundle.
                    bind_desktop_cache()
                    return directory / MAIN
                subprocess.run(['/bin/cp', '-cRP', str(selected), str(copy)], check=True,
                               timeout=25, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                verify_desktop(stage / MAIN)
                if desktop_update.version(copy) != desktop_update.version(selected):
                    raise ValueError('复制期间 Claude Desktop 版本已变化')
            bind_desktop_cache()
            destination = directory / 'Claude.app'
            if destination.exists():
                _swap(copy, destination)
            else:
                copy.rename(destination)
        return directory / MAIN
