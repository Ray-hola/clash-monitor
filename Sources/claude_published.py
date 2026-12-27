"""Darwin readable, non-user-executable snapshots for macOS privacy attribution."""
import ctypes
import hashlib
import os
from pathlib import Path
import re
import stat
import secrets
import tempfile
import time

import santa_policy as policy

EXE = Path('Contents/MacOS/claude')
FILES = (EXE, Path('Contents/Info.plist'), Path('Contents/_CodeSignature/CodeResources'),
         Path('Contents/CodeResources'))
NATIVE = '.quixu/cli-packages/claude/node_modules/@anthropic-ai/claude-code/bin/claude.exe'


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()


def _clone(source, dest, uid, executable):
    # No links in any path component. Never follow a directory controlled by
    # another account or copy arbitrary bundle contents as administrator.
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK | 0x20000000)  # O_NOFOLLOW_ANY
    try:
        info = os.fstat(fd)
        managed_file = executable and (info.st_uid, info.st_gid) == (0, 60000 + uid)
        if (not stat.S_ISREG(info.st_mode) or not (info.st_uid == uid or managed_file)
                or (not executable and info.st_nlink != 1)
                or info.st_mode & 0o6000 or info.st_size > (600 << 20 if executable else 1 << 20)):
            raise ValueError('拒绝来源异常的 CLI 文件')
        dest.parent.mkdir(parents=True, exist_ok=True)
        directory = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if ctypes.CDLL(None, use_errno=True).fclonefileat(fd, directory, os.fsencode(dest.name), 2):
                raise OSError(ctypes.get_errno(), 'CLI 快照克隆失败')
        finally:
            os.close(directory)
        os.chown(dest, 0, 60000 + uid)
        dest.chmod(0o754 if executable else 0o644)
    finally:
        os.close(fd)


def validate(binary, uid):
    root = policy.validate_public(uid)
    info = binary.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 60000 + uid
            or stat.S_IMODE(info.st_mode) != 0o754 or not binary.is_relative_to(root)
            or binary.resolve(strict=True) != binary):
        raise ValueError('CLI 签名副本的执行权限不符合专用组限制')
    for p in binary.parents:
        meta = p.lstat()
        if meta.st_uid or stat.S_IMODE(meta.st_mode) != 0o755:
            raise ValueError('CLI 签名副本的目录权限异常')
        if p == root:
            break
    return binary


def _publish(source, uid, bundle, *, current=None, expected=None):
    import claude_runtime as runtime
    root = policy.validate_public(uid)
    # Work in a root-only staging area. No executable is visible to the user
    # until its execute bits and owner have been checked and its signature verified.
    with tempfile.TemporaryDirectory(dir='/private/var/root') as temp:
        stage = Path(temp) / 'verified'
        if bundle:
            for rel in FILES:
                try:
                    _clone(source / rel, stage / 'claude.app' / rel, uid, rel == EXE)
                except FileNotFoundError:
                    if rel != Path('Contents/CodeResources'):
                        raise
            binary = stage / 'claude.app' / EXE
            runtime.verify(binary.parents[2], runtime.CLI)
        else:
            binary = stage / 'claude.exe'
            _clone(source, binary, uid, True)
        runtime.verify(binary, runtime.CLI)
        for parent in binary.parents:
            parent.chmod(0o755)
            if parent == stage:
                break
        key = digest(binary)
        if expected is not None and key != expected:
            raise ValueError('备份与登记的 CLI 摘要不同，未还原')
        target = root / key
        if current is not None and not current():
            raise ValueError('复核期间检测到版本或保护状态变化')
        policy.validate_public(uid)
        if not target.exists():
            try:
                stage.rename(target)
            except OSError:
                if not target.is_dir():
                    raise
        installed = validate(target / binary.relative_to(stage), uid)
        if stage.exists():
            if digest(installed) != key:
                raise ValueError('现有只读副本与已验证版本不符')
            runtime.verify(installed.parents[2] if bundle else installed, runtime.CLI)
        return installed


def bundles(cache):
    for version in cache.iterdir():
        if not re.fullmatch(r'\d+\.\d+\.\d+', version.name) or version.is_symlink() or not version.is_dir():
            continue
        for build in version.iterdir():
            if re.fullmatch(r'[0-9a-f]{8,64}', build.name) and not build.is_symlink() and build.is_dir():
                yield build / 'claude.app'


def prepare(uid, home):
    """Called only during administrator-confirmed preparation / Desktop launch."""
    if os.geteuid() != 0 or os.stat('/dev/console').st_uid != uid:
        raise ValueError('只支持当前登录用户')
    cache = policy.validate_root(uid) / 'desktop-code'
    if not cache.exists():
        cache = home / 'Library/Application Support/Claude/claude-code'
    if cache.is_dir() and cache.resolve() == cache:
        for bundle in bundles(cache):
            if not bundle.is_symlink() and (bundle / EXE).is_file():
                _publish(bundle, uid, True)
    native = home / NATIVE
    if native.is_file() and native.resolve() == native:
        _publish(native, uid, False)


def lookup(source, uid, *, wait=0):
    if not policy.configured(uid) or not policy.public(uid).exists():
        return None
    root = policy.validate_public(uid)
    relative = Path('claude.app') / EXE if source.parts[-3:-1] == ('Contents', 'MacOS') else Path('claude.exe')
    before = source.stat()
    target = root / digest(source) / relative
    deadline = time.monotonic() + wait
    while wait and not target.is_file() and time.monotonic() < deadline:
        time.sleep(0.15)
    after = source.stat()
    if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
        raise ValueError('CLI 在复核过程中发生变化')
    if target.is_file():
        return validate(target, uid)
    if wait:
        raise ValueError('新版 CLI 仍在安全复核中，请稍后重试')
    return None


def link_bundles(cache, uid, restore=False):
    # Run *only* after switching to the user's protected group. Redirect
    # only exact matches. An unknown update still runs in the private cache.
    import claude_runtime as runtime
    if runtime.protected_directory() != policy.root(uid) or cache != policy.root(uid) / 'desktop-code':
        raise ValueError('CLI 目录身份异常')
    if not cache.is_dir() or cache.resolve(strict=True) != cache:
        raise ValueError('CLI 目录已变化')
    for bundle in bundles(cache):
        saved = bundle.with_name('.clash-monitor-original')
        if bundle.is_symlink():
            if not restore:
                continue
            if saved.is_symlink() or not saved.is_dir():
                raise ValueError('缺少内置 CLI 原件，已停止恢复')
            target = lookup(saved / EXE, uid)
            if target is None or os.readlink(bundle) != str(target.parents[2]):
                raise ValueError('CLI 指向已变化，已停止恢复')
            runtime._swap(bundle, saved)
            saved.unlink()
            continue
        if restore or not (bundle / EXE).is_file():
            continue
        target = lookup(bundle / EXE, uid)
        if target is not None:
            link_one(bundle, target, uid)


def link_one(bundle, target, uid):
    """Exchange as the isolated user. Keep every displaced signed original."""
    import claude_runtime as runtime
    if (runtime.protected_directory() != policy.root(uid)
            or bundle.parents[2] != policy.root(uid) / 'desktop-code'
            or bundle.name != 'claude.app' or bundle.resolve(strict=True) != bundle):
        raise ValueError('CLI 下载包路径异常')
    target = validate(target, uid)
    source = bundle / EXE
    before = runtime.fingerprint(source)
    runtime.verify(target, runtime.CLI)
    if digest(source) != target.parents[3].name:
        raise ValueError('内置 CLI 已更新，等待下一次复核')
    saved = bundle.with_name('.clash-monitor-original')
    if os.path.lexists(saved):
        # A same-version reinstall can replace the symlink with a fresh bundle.
        # Never overwrite the older backup or adopt an unrelated file.
        if saved.is_symlink() or not saved.is_dir() or lookup(saved / EXE, uid) is None:
            raise ValueError('发现不匹配的原件，未覆盖')
        archive = bundle.with_name('.clash-monitor-previous-' + secrets.token_hex(12))
        if ctypes.CDLL(None, use_errno=True).renamex_np(os.fsencode(saved), os.fsencode(archive), 4):
            raise OSError(ctypes.get_errno(), '无法保留上一版 CLI 原件')
    saved.symlink_to(target.parents[2])
    try:
        if runtime.fingerprint(source) != before:
            raise ValueError('切换前 CLI 版本已变化')
        runtime._swap(bundle, saved)
        try:
            if (saved.is_symlink() or runtime.fingerprint(saved / EXE) != before
                    or os.readlink(bundle) != str(target.parents[2])):
                raise ValueError('切换期间 CLI 版本已变化')
        except Exception:
            if bundle.is_symlink() and os.readlink(bundle) == str(target.parents[2]):
                runtime._swap(bundle, saved)
            raise
    finally:
        if saved.is_symlink() and os.readlink(saved) == str(target.parents[2]):
            saved.unlink()
