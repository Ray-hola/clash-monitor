"""Prune only complete, signed Clash Monitor installation sets after a verified install."""
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess

APPS = {'Clash Monitor.app': ('local.clashforclaude.app', 'ClashForClaude'),
        'Clash Monitor Checks.app': ('local.clashforclaude.checks', 'ClashForClaudeChecks'),
        'Claude Gateway.app': ('local.clashforclaude.claude-entry', 'ClaudeGateway')}


def signed_version(folder, *, backup=False):
    if (folder.resolve(strict=True) != folder or not folder.is_dir()
            or folder.stat().st_uid != os.getuid()):
        raise ValueError('安装目录路径或所有者异常')
    if backup and set(x.name for x in folder.iterdir()) != set(APPS):
        raise ValueError('非标准备份目录')
    versions = set()
    for name, identity in APPS.items():
        app = folder / name
        info = app / 'Contents/Info.plist'
        if info.resolve(strict=True) != info or app.stat().st_uid != os.getuid():
            raise ValueError('应用路径或所有者异常')
        data = plistlib.loads(info.read_bytes())
        if (data.get('CFBundleIdentifier'), data.get('CFBundleExecutable')) != identity:
            raise ValueError('应用标识不匹配')
        version = data.get('CFBundleShortVersionString', '')
        if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
            raise ValueError('应用版本异常')
        subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)],
                       capture_output=True, check=True, timeout=20)
        versions.add(version)
    if len(versions) != 1:
        raise ValueError('组件版本不一致')
    return versions.pop()


def mapped_backups(folders):
    # After an atomic app swap, ps can still report the original launch path.
    # Match the actual mapped executables, even if the app has moved twice.
    paths = {str(p / name / 'Contents/MacOS' / exe): p
             for p in folders for name, (_, exe) in APPS.items()}
    result = subprocess.run(['/usr/sbin/lsof', '-nP', '-a', '-d', 'txt', '-Fn', *paths],
                            capture_output=True, text=True, timeout=15)
    # lsof also returns 1 when only some of the named files are in use.
    if result.returncode not in (0, 1) or result.stderr:
        raise ValueError('无法核对运行中的应用')
    names = {line[1:] for line in result.stdout.splitlines() if line.startswith('n')}
    if names - paths.keys() or (result.stdout and not names):
        raise ValueError('运行路径无法识别')
    return {paths[name] for name in names}


def prune(home, build):
    if not os.getuid():
        raise ValueError('请以当前普通用户身份安装')
    root = home / 'Library/Application Support/ClashForClaude/backups'
    if root.resolve(strict=True) != root or root.stat().st_uid != os.getuid():
        raise ValueError('备份目录异常')
    installed = signed_version(home / 'Applications')
    if installed != signed_version(build):
        raise ValueError('安装版本与构建不一致，保留全部备份')
    valid = []
    for p in sorted(root.iterdir(), reverse=True):
        if not re.fullmatch(r'[0-9]{8}-[0-9]{6}-install', p.name) or p.is_symlink():
            continue
        try:
            mark = p.stat()
            version = signed_version(p, backup=True)
        except (ValueError, OSError, subprocess.SubprocessError, plistlib.InvalidFileException):
            print('跳过未核实的备份', p.name)
            continue
        valid.append((p, version, mark))
    if len(valid) < 2:
        return
    try:
        mapped = mapped_backups(p for p, _, _ in valid)
    except (OSError, ValueError, subprocess.SubprocessError):
        print('无法确认运行文件，跳过备份清理')
        return
    keep = next((p for p, v, _ in valid if p in mapped and v != installed), None)
    if keep is None:
        keep = next((p for p, v, _ in valid if v != installed), valid[0][0])
    print('保留回滚备份', keep.name)
    processes = subprocess.check_output(['/bin/ps', '-axo', 'comm='], text=True, timeout=5)
    removed = 0
    for p, version, mark in valid:
        if p == keep or p in mapped or str(p) + '/' in processes:
            continue
        if (not os.path.samestat(p.lstat(), mark) or p.stat().st_mtime_ns != mark.st_mtime_ns
                or set(x.name for x in p.iterdir()) != set(APPS)):
            raise ValueError('备份在清理期间变化，停止清理')
        shutil.rmtree(p)
        removed += 1
    print('已清理旧安装备份', removed)


if __name__ == '__main__':
    prune(Path.home(), Path(__file__).resolve().parents[1] / 'build')
