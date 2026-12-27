#!/usr/bin/python3 -I
"""Opt-in Darwin directory boundaries for verified Claude installations.

Only directory metadata is changed. Keep open directory descriptors across
validation, backup, permission changes, access probes and rollback.
"""
import argparse
import contextlib
import datetime
import errno
import fcntl
import grp
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import sys
import tempfile


TEAM = 'Q6L2SF6YDW'
CLI = 'com.anthropic.claude-code'
DESKTOP = 'com.anthropic.claudefordesktop'
DENY_DELETE = '0: group:everyone deny delete'
FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C'}


def require(value, message):
    if not value:
        raise ValueError(message)


def locations(home):
    support = home / 'Library/Application Support'
    return {
        'desktop': Path('/Applications/Claude.app'),
        'desktop-user': home / 'Applications/Claude.app',
        'desktop-code': support / 'Claude/claude-code',
        'twin-code': support / 'Claude Twin-3p/claude-code',
        'guixu-code': home / '.quixu/cli-packages/claude/node_modules/@anthropic-ai',
    }


@contextlib.contextmanager
def directory(path):
    require(path.is_absolute() and '..' not in path.parts, '目录路径异常')
    fd = os.open('/', FLAGS)
    try:
        for part in path.parts[1:]:
            child = os.open(part, FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def at(fd, *cmd):
    old = os.open('.', FLAGS)
    try:
        os.fchdir(fd)
        return subprocess.run([*cmd, '.'], env=ENV, capture_output=True, text=True,
                              timeout=8, check=True).stdout
    finally:
        os.fchdir(old)
        os.close(old)


def acl(fd):
    return [line.strip() for line in at(fd, '/bin/ls', '-lde').splitlines()[1:] if line.strip()]


def metadata(fd):
    s = os.fstat(fd)
    require(not s.st_flags, '目录包含特殊保护标志')
    return {'key': [s.st_dev, s.st_ino], 'owner': s.st_uid, 'group': s.st_gid,
            'mode': stat.S_IMODE(s.st_mode), 'acl': acl(fd)}


def bound(path, fd):
    with directory(path) as current:
        require(os.path.samestat(os.fstat(fd), os.fstat(current)), '目录已被替换 ' + str(path))


def signed(path, identity):
    require(path.resolve(strict=True) == path, '签名目标存在路径重定向')
    req = f'anchor apple generic and certificate leaf[subject.OU] = "{TEAM}" and identifier "{identity}"'
    result = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=' + req, str(path)],
                            env=ENV, capture_output=True, timeout=25)
    require(result.returncode == 0, 'Claude 签名核验失败 ' + str(path))


def validate_contents(name, path, fd):
    entries = set(os.listdir(fd)) - {'.DS_Store'}
    if name in ('desktop', 'desktop-user'):
        require(entries == {'Contents'}, '应用目录含有额外文件')
        signed(path, DESKTOP)
        return [path / 'Contents/MacOS/Claude']
    if name == 'guixu-code':
        require(entries <= {'claude-code', 'claude-code-darwin-arm64', 'claude-code-darwin-x64'},
                '归墟目录含有其他包，拒绝修改')
        paths = [path / part / ('bin/claude.exe' if part == 'claude-code' else 'claude')
                 for part in sorted(entries)]
    else:
        require(all(re.fullmatch(r'\d+\.\d+\.\d+', item) for item in entries), '非预期版本目录')
        paths = sorted(path.glob('*/*/claude.app/Contents/MacOS/claude'))
        require({p.parts[-6] for p in paths} == entries, '存在无法识别的版本')
    require(paths, '没有核验到官方 Claude Code 程序')
    for executable in paths:
        signed(executable, CLI)
    return paths


def locked(before, uid):
    return dict(before, owner=0, group=60000 + uid, mode=0o770, acl=[DENY_DELETE])


def change(fd, target):
    current = metadata(fd)
    require(current['key'] == target['key'] and current['acl'] in ([], [DENY_DELETE]),
            '目录或访问控制列表已变化')
    if not current['acl'] and target['acl']:
        at(fd, '/bin/chmod', '+a', 'everyone deny delete')
    os.fchown(fd, target['owner'], target['group'])
    os.fchmod(fd, target['mode'])
    if current['acl'] and not target['acl']:
        at(fd, '/bin/chmod', '-a', 'everyone deny delete')
    require(metadata(fd) == target, '目录权限复核未通过')


def as_user(account, gid, action):
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([gid])
            os.setgid(gid)
            os.setuid(account.pw_uid)
            action()
            os._exit(0)
        except BaseException as error:
            print(f'身份对照失败 gid={gid} {error}', file=sys.stderr, flush=True)
            os._exit(1)
    require(os.waitpid(pid, 0)[1] == 0, f'身份对照未通过 gid={gid}')


def exec_probe(path, allowed):
    # These temporary binaries are copies of /usr/bin/true. No network, shell
    # or third-party program is used, even when a negative check fails.
    try:
        child = subprocess.run([str(path)], env=ENV, timeout=4)
    except PermissionError as exc:
        require(not allowed and exc.errno in (errno.EACCES, errno.EPERM), '执行权限异常')
    else:
        require(allowed and child.returncode == 0, '普通身份可以执行新文件')


def exercise(account, path, files, test_updates):
    isolated = 60000 + account.pw_uid

    def inspect(allowed):
        require(os.access(path, os.X_OK) == allowed, '目录穿越权限异常')
        for item in files:
            require(os.access(item, os.X_OK) == allowed, 'Claude 文件执行权限异常')
        exec_probe(Path('/usr/bin/true'), True)

    as_user(account, account.pw_gid, lambda: inspect(False))
    as_user(account, isolated, lambda: inspect(True))
    if not test_updates:
        return

    # Only the protected non-root identity writes in the user directory.
    folder = path / ('.cm-test-' + secrets.token_hex(16))
    update, target = folder / 'incoming', folder / 'new-version'

    def publish():
        subprocess.run(['/bin/cp', '/usr/bin/true', str(update)], check=True, env=ENV)
        update.chmod(0o755)
        update.replace(target)

    def clean():
        for item in (update, target):
            item.unlink(missing_ok=True)
        folder.rmdir()

    as_user(account, isolated, lambda: (folder.mkdir(), folder.chmod(0o755)))
    try:
        for _ in range(2):
            as_user(account, isolated, publish)
            as_user(account, account.pw_gid, lambda: exec_probe(target, False))
            as_user(account, isolated, lambda: exec_probe(target, True))
    finally:
        as_user(account, isolated, clean)


def inspect(account, stack, saved=None):
    plan = {}
    for name, path in locations(Path(account.pw_dir)).items():
        if saved is not None and name not in saved:
            continue
        try:
            fd = stack.enter_context(directory(path))
        except FileNotFoundError:
            if saved is None:
                continue
            raise
        before = metadata(fd)
        if saved is None:
            require((before['owner'], before['group']) == (account.pw_uid, account.pw_gid)
                    and before['mode'] in (0o700, 0o755) and not before['acl'],
                    '已有其他权限设置，未修改 ' + str(path))
            files = validate_contents(name, path, fd)
        else:
            require(before == locked(saved[name], account.pw_uid), '目录或权限已变化 ' + str(path))
            files = []
        bound(path, fd)
        plan[name] = (path, fd, before, files)
    require(plan and (saved is None or set(plan) == set(saved)), '没有找到完整的受管目录')
    return plan


def apply(account, plan, restore=None):
    changes = []
    try:
        for name, (path, fd, before, files) in plan.items():
            bound(path, fd)
            require(metadata(fd) == before, '权限已变化')
            target = restore[name] if restore else locked(before, account.pw_uid)
            changes.append((fd, before))
            change(fd, target)
            bound(path, fd)
            if not restore:
                probe = name.endswith('-code')
                exercise(account, path, files, probe)
                print('执行权限核验通过', name, '创建及原子替换均拒绝普通执行' if probe else '应用目录已限制', flush=True)
        for name, (path, fd, before, _) in plan.items():
            bound(path, fd)
            require(metadata(fd) == (restore[name] if restore else locked(before, account.pw_uid)),
                    '最终复核未通过')
    except BaseException:
        failed = []
        for fd, before in reversed(changes):
            try:
                if metadata(fd) != before:
                    change(fd, before)
            except Exception:
                failed.append(before['key'])
        require(not failed, f'回滚未完成，请检查备份 {failed}')
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('inspect', 'protect', 'restore', 'verify'))
    parser.add_argument('--uid', required=True, type=int)
    parser.add_argument('--backup')
    args = parser.parse_args()
    require(500 <= args.uid < 2500 and os.stat('/dev/console').st_uid == args.uid, '仅限当前登录用户')
    account = pwd.getpwuid(args.uid)
    require(account.pw_dir == '/Users/' + account.pw_name, '非标准用户目录')
    try:
        grp.getgrgid(60000 + args.uid)
    except KeyError:
        pass
    else:
        raise ValueError('专用组已被占用')
    with contextlib.ExitStack() as stack:
        if args.action == 'inspect':
            print('已核验', ', '.join(inspect(account, stack)))
            return
        require(os.getuid() == os.geteuid() == 0, '需要管理员权限')
        os.umask(0o077)
        root = Path('/private/var/root') / f'ClashMonitor-Execution-{args.uid}'
        root.mkdir(mode=0o700, exist_ok=True)
        require(root.resolve(strict=True) == root and root.stat().st_uid == 0
                and stat.S_IMODE(root.stat().st_mode) == 0o700, '备份目录权限异常')
        lock = stack.enter_context((root / 'lock').open('a'))
        fcntl.flock(lock, fcntl.LOCK_NB | fcntl.LOCK_EX)
        if args.action == 'protect':
            plan = inspect(account, stack)
            folder = Path(tempfile.mkdtemp(prefix=datetime.datetime.now().strftime('dirs-%Y%m%d-%H%M%S-'), dir=root))
            with (folder / 'meta.json').open('x') as out:
                json.dump({name: info[2] for name, info in plan.items()}, out)
                out.flush()
                os.fsync(out.fileno())
            print('目录恢复记录', folder, flush=True)
            apply(account, plan)
            (folder / 'verified').touch()
        else:
            require(args.backup and re.fullmatch(r'dirs-\d{8}-\d{6}-[a-z0-9_]{8}', args.backup), '请指定备份目录名')
            folder = root / args.backup
            require(folder.resolve(strict=True) == folder, '备份目录异常')
            saved = json.loads((folder / 'meta.json').read_text())
            plan = inspect(account, stack, saved)
            if args.action == 'restore':
                apply(account, plan, saved)
            else:
                for name, (path, fd, _, _) in plan.items():
                    exercise(account, path, validate_contents(name, path, fd), name.endswith('-code'))
        print(json.dumps(dict(action=args.action, directories=len(plan), verified=True)), flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        sys.exit(str(error))
