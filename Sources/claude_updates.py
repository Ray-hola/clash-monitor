"""Session-bound update verification. No RPC, new elevation or policy edits."""
import fcntl
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import threading
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import claude_published as published
import claude_runtime as runtime
import santa_policy as policy

INTERVAL = 1.0
SETTLE = 0.8
RETRY = (2, 5, 15, 60, 300)
LABELS = {'desktop': 'Claude Desktop', 'mirror': '受保护桌面版',
          'bundle': '内置 Claude Code', 'native': '本机 Claude Code'}


def stamp(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    return s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def fingerprint(kind, path):
    entry = stamp(path)
    if entry is None or kind == 'native':
        return entry
    if stat.S_ISLNK(entry[2]):
        return entry, os.readlink(path)
    if not stat.S_ISDIR(entry[2]):
        return entry
    files = published.FILES if kind == 'bundle' else (
        'Contents/MacOS/Claude', 'Contents/Info.plist', 'Contents/_CodeSignature/CodeResources')
    return entry, tuple(stamp(path / name) for name in files)


def linked_snapshot(path, uid):
    dest = Path(os.readlink(path))
    if (dest.name != 'claude.app' or dest.parent.parent != policy.public(uid)
            or not re.fullmatch('[0-9a-f]{64}', dest.parent.name)):
        raise ValueError('内置 CLI 指向未知目录，未覆盖')
    return dest


def candidates(uid, home):
    private = policy.validate_root(uid)
    policy.validate_public(uid)
    native = home / published.NATIVE
    if os.path.lexists(native):
        yield 'native', native
    cache = private / 'desktop-code'
    if os.path.lexists(cache):
        if not stat.S_ISDIR(cache.lstat().st_mode) or cache.resolve(strict=True) != cache:
            raise ValueError('专用下载目录重定向，未处理')
        for bundle in published.bundles(cache):
            if os.path.lexists(bundle):
                yield 'bundle', bundle
    # Recheck the installed app and the in-use mirror. Never replace the
    # running Electron bundle. stage_desktop revalidates on the next launch.
    for app in (Path('/Applications/Claude.app'), home / 'Applications/Claude.app'):
        if os.path.lexists(app):
            yield 'desktop', app
            break
    if os.path.lexists(private / 'Claude.app'):
        yield 'mirror', private / 'Claude.app'


def user_task(uid, home, action, *args):
    # Drop all privileges before opening any user-side Python module, touching
    # a writable directory or inspecting an entire Desktop bundle.
    gid = 60000 + uid
    result = subprocess.run(['/usr/bin/python3', '-IB', str(Path(__file__).resolve()),
                             action, *args], user=uid, group=gid, extra_groups=[gid],
                            cwd='/', env={'PATH': '/usr/bin:/bin', 'HOME': str(home)},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=48)
    if result.returncode:
        raise ValueError({10: '桌面程序未通过官方签名复核', 11: '内置 CLI 切换失败，原件已保留',
                          12: '专用身份或缓存路径异常', 13: '桌面程序正在启动，稍后重试'
                          }.get(result.returncode, '专用组复核失败，退出码 %d' % result.returncode))
    if action == 'desktop':
        version = result.stdout.decode('ascii').strip()
        if not re.fullmatch(r'[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}', version):
            raise ValueError('桌面程序版本信息无效')
        return version


def run_user(args):
    uid = os.getuid()
    private = runtime.protected_directory()
    if not uid or private != policy.root(uid):
        return 12
    if len(args) == 2 and args[0] == 'desktop':
        app = Path(args[1])
        if app not in (Path('/Applications/Claude.app'), Path.home() / 'Applications/Claude.app',
                       private / 'Claude.app'):
            return 12
        try:
            import desktop_update
            version = desktop_update.version(app)
            runtime.verify_desktop(app / 'Contents/MacOS/Claude')
            if desktop_update.version(app) != version:
                return 10
            print(version)
        except (ValueError, OSError, subprocess.SubprocessError):
            return 10
        return 0
    if (len(args) != 4 or args[0] != 'link' or not re.fullmatch(r'\d+\.\d+\.\d+', args[1])
            or not re.fullmatch('[0-9a-f]{8,64}', args[2]) or not re.fullmatch('[0-9a-f]{64}', args[3])):
        return 12
    cache = private / 'desktop-code'
    original = Path.home() / 'Library/Application Support/Claude/claude-code'
    if not original.is_symlink() or os.readlink(original) != str(cache):
        return 12
    with (private / '.desktop-lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 13
        try:
            bundle = cache / args[1] / args[2] / 'claude.app'
            target = policy.validate_public(uid) / args[3] / 'claude.app' / published.EXE
            published.link_one(bundle, target, uid)
        except (ValueError, OSError, subprocess.SubprocessError):
            return 11
    return 0


def review(uid, home, kind, path, current):
    if kind in ('desktop', 'mirror'):
        version = user_task(uid, home, 'desktop', str(path))
        return '签名已复核', version
    bundle = kind == 'bundle'
    if path.is_symlink():
        if not bundle:
            raise ValueError('本机 CLI 被重定向，未覆盖')
        dest = linked_snapshot(path, uid)
        if not os.path.lexists(dest.parent):
            original = path.with_name('.clash-monitor-original')
            if original.is_symlink() or not original.is_dir():
                raise ValueError('只读副本和原件均不可用，未替换')
            target = published._publish(original, uid, True, current=current, expected=dest.parent.name)
            if target != dest / published.EXE:
                raise ValueError('还原副本的路径不匹配')
            return '已按原有摘要修复只读副本', target
        published.validate(dest / published.EXE, uid)
        runtime.verify(dest, runtime.CLI)
        return '只读副本已核验', dest / published.EXE
    if path.resolve(strict=True) != path:
        raise ValueError('更新路径重定向，已拒绝')
    target = published._publish(path, uid, bundle, current=current)
    if bundle:
        if not current():
            raise ValueError('版本已变化，等待重新复核')
        user_task(uid, home, 'link', path.parent.parent.name, path.parent.name, target.parents[3].name)
        if not path.is_symlink() or os.readlink(path) != str(target.parents[2]):
            raise ValueError('切换后复核失败')
        return '已自动接入只读副本', target
    return '已自动核验并发布只读副本', target


def message(error):
    if isinstance(error, OSError):
        return '文件读取或切换失败 errno=%s' % error.errno
    if isinstance(error, subprocess.TimeoutExpired):
        return '签名或切换超时'
    return str(error)[:130] if isinstance(error, ValueError) else type(error).__name__


class Monitor:
    """Only changed files are hashed or signature checked. No work on the PF timer."""
    def __init__(self, uid, home):
        self.uid = uid
        self.home = home
        self.seen = {}
        self.pending = {}
        self.failed = {}
        self.outputs = {}
        self.result = dict(ok=True, detail='正在检查已安装版本')
        self.last = '已启用自动复核'
        self.lease = 0
        self.desktop_version = ''

    def allowed(self):
        return (self.lease > time.monotonic() and os.geteuid() == 0
                and os.stat('/dev/console').st_uid == self.uid)

    def tick(self):
        if not self.allowed():
            self.result = dict(ok=False, detail='等待防火墙、Santa 和登录用户核验')
            return
        live = set()
        for kind, path in candidates(self.uid, self.home):
            key = (kind, path)
            live.add(key)
            try:
                mark = fingerprint(kind, path)
                now = time.monotonic()
                if mark is None:
                    continue
                previous = self.outputs.get(key)
                if self.seen.get(key) != mark or (previous and stamp(previous[0]) != previous[1]):
                    if kind == 'mirror':
                        self.desktop_version = ''
                    self.outputs.pop(key, None)
                    self.seen[key] = mark
                    self.pending[key] = (now + SETTLE, 0)
                    self.failed.pop(key, None)
                    continue
                if key not in self.pending or now < self.pending[key][0]:
                    continue
                if not self.allowed():
                    break
                def current():
                    return self.allowed() and fingerprint(kind, path) == mark
                # Check the actual Santa policy before each changed release.
                policy.audit(self.uid)
                if not current():
                    continue
                was_bundle = kind == 'bundle' and not path.is_symlink()
                result, output = review(self.uid, self.home, kind, path, current)
                # A successful link intentionally changes the bundle fingerprint.
                after = fingerprint(kind, path)
                if after != mark and not (was_bundle and path.is_symlink()):
                    continue
                if kind in ('desktop', 'mirror'):
                    if kind == 'mirror':
                        self.desktop_version = output
                elif output is not None:
                    if kind == 'bundle' and linked_snapshot(path, self.uid) / published.EXE != output:
                        raise ValueError('内置程序在复核期间已切换')
                    self.outputs[key] = (output, stamp(output))
                self.seen[key] = after
                self.pending.pop(key, None)
                self.failed.pop(key, None)
                self.last = LABELS[kind] + ' · ' + result
                self.result = dict(ok=True, detail=self.last)
            except Exception as exc:
                attempt = self.pending.get(key, (0, 0))[1]
                delay = RETRY[min(attempt, len(RETRY) - 1)]
                self.pending[key] = (time.monotonic() + delay, attempt + 1)
                self.failed[key] = f'{LABELS[kind]} · {message(exc)} · {delay} 秒后重试'
        for key in (set(self.seen) | set(self.pending)) - live:
            if key[0] == 'mirror':
                self.desktop_version = ''
            self.seen.pop(key, None)
            self.pending.pop(key, None)
            self.failed.pop(key, None)
            self.outputs.pop(key, None)
        if self.failed:
            self.result = dict(ok=False, detail=next(iter(self.failed.values())))
        elif self.pending:
            self.result = dict(ok=True, detail='正在复核 Claude 更新')
        else:
            self.result = dict(ok=True, detail=self.last)
        if self.desktop_version:
            self.result = dict(self.result, desktop_version=self.desktop_version)

    def loop(self):
        while True:
            try:
                self.tick()
            except Exception as exc:
                self.result = dict(ok=False, detail='自动复核 · ' + message(exc))
            time.sleep(INTERVAL)

    def start(self):
        threading.Thread(target=self.loop, daemon=True, name='claude-updates').start()


if __name__ == '__main__':
    sys.exit(run_user(sys.argv[1:]))
