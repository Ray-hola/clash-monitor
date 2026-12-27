#!/usr/bin/python3 -I
"""One-shot macOS execution policy for verified, user-owned Claude binaries.

No set-id bits, no service. Backups are private to root. Restore only touches
the same files and original users after verifying device, inode and SHA-256.
"""
import argparse
import contextlib
import datetime
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile

TEAM = 'Q6L2SF6YDW'
CLI = 'com.anthropic.claude-code'
DESKTOP = 'com.anthropic.claudefordesktop'
# Keep unrelated executable and library files, including shared runtimes, out.
PROGRAMS = {
    'MacOS/Claude': DESKTOP,
    'Helpers/Claude iOS Sim.app/Contents/MacOS/claude-ios-sim': 'com.anthropic.claude.ios-sim',
    'Frameworks/Squirrel.framework/Versions/A/Resources/ShipIt': 'ShipIt',
    'Resources/app.asar.unpacked/resources/github-mcp/github-mcp-server': 'github-mcp-server',
    'Resources/app.asar.unpacked/node_modules/node-pty/build/Release/spawn-helper': 'spawn-helper',
}
for name in ('disclaimer', 'app-cu-helper', 'chrome-native-host', 'claude-ssh-askpass', 'permission-fixer'):
    PROGRAMS['Helpers/' + name] = name
for name in ('app_shim_loader', 'chrome_crashpad_handler'):
    PROGRAMS['Frameworks/Electron Framework.framework/Versions/A/Helpers/' + name] = name
for suffix in ('', ' (GPU)', ' (Plugin)', ' (Renderer)'):
    name = 'Claude Helper' + suffix
    PROGRAMS[f'Frameworks/{name}.app/Contents/MacOS/{name}'] = DESKTOP + '.helper'


def ensure(condition, reason):
    if not condition:
        raise ValueError(reason)


def targets(home):
    for root in (Path('/Applications'), home/'Applications'):
        app = root / 'Claude.app/Contents'
        if (app / 'MacOS/Claude').is_file():
            for name, identity in PROGRAMS.items():
                path = app / name
                if path.is_file():
                    yield path, identity
    npm = home / '.quixu/cli-packages/claude/node_modules/@anthropic-ai'
    for name in ('claude-code/bin/claude.exe', 'claude-code-darwin-arm64/claude'):
        path = npm / name
        if path.is_file():
            yield path, CLI
    for profile in ('Claude', 'Claude Twin-3p'):
        directory = home / 'Library/Application Support' / profile / 'claude-code'
        for path in sorted(directory.glob('*/*/claude.app/Contents/MacOS/claude')):
            if (re.fullmatch(r'\d+\.\d+\.\d+', path.parts[-6])
                    and re.fullmatch('[0-9a-f]{8,64}', path.parts[-5])):
                yield path, CLI


def signature(path, identifier):
    requirement = f'anchor apple generic and certificate leaf[subject.OU] = "{TEAM}" and identifier "{identifier}"'
    result = subprocess.run(['/usr/bin/codesign', '--verify', '--strict', '-R=' + requirement, str(path)],
                            capture_output=True, timeout=35)
    ensure(not result.returncode, f'签名验证失败 {path}')


def digest(stream):
    sha = hashlib.sha256()
    stream.seek(0)
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        sha.update(block)
    stream.seek(0)
    return sha.hexdigest()


def attrs(s):
    return [s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)]


def key(s):
    return (s.st_dev, s.st_ino)


def check_path(path, stream):
    ensure(path.resolve(strict=True) == path and key(path.lstat()) == key(os.fstat(stream.fileno())),
           f'目标路径已变更 {path}')


def inventory(account, stack):
    original = [account.pw_uid, account.pw_gid, 0o755]
    protected = [0, 60000 + account.pw_uid, 0o754]
    items = {}
    for path, identity in targets(Path(account.pw_dir)):
        ensure(path.resolve(strict=True) == path, f'不接受重定向 {path}')
        stream = stack.enter_context(os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb'))
        info = os.fstat(stream.fileno())
        ensure(stat.S_ISREG(info.st_mode) and attrs(info) in (original, protected)
               and not info.st_flags, f'非预期文件或权限 {path}')
        k = key(info)
        if k in items:
            item = items[k]
            ensure(identity == item['identity'] == CLI, '硬链接身份不匹配')
            item['paths'].append(str(path))
        else:
            signature(path, identity)
            items[k] = dict(stream=stream, paths=[str(path)], identity=identity, before=attrs(info),
                            inode=list(k), sha256=digest(stream))
        check_path(path, stream)
    ensure(items, '未找到 Claude 文件')
    for item in items.values():
        s = os.fstat(item['stream'].fileno())
        ensure(s.st_nlink == len(item['paths']), '发现未知硬链接，拒绝修改 ' + item['paths'][0])
    return list(items.values())


def verify_access(account, gid, paths, allowed):
    # Check X_OK with real process credentials, without launching user programs.
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([gid])
            os.setgid(gid)
            os.setuid(account.pw_uid)
            for path in paths:
                if not os.access(path, os.R_OK) or os.access(path, os.X_OK) != allowed:
                    os._exit(2)
            os._exit(0)
        except BaseException:
            os._exit(3)
    ensure(os.waitpid(pid, 0)[1] == 0, f'执行权限对照未通过 gid={gid} allowed={allowed}')


def set_attrs(stream, target):
    fd = stream.fileno()
    uid, gid, mode = target
    os.fchown(fd, uid, gid)
    os.fchmod(fd, mode)
    ensure(attrs(os.fstat(fd)) == target, '权限写入核验失败')


def save_backup(folder, items):
    manifest = []
    for i, item in enumerate(items):
        stream = item['stream']
        path = folder / f'{i:03d}.bin'
        stream.seek(0)
        with path.open('xb') as backup:
            shutil.copyfileobj(stream, backup, 1024 * 1024)
            backup.flush()
            os.fsync(backup.fileno())
        with path.open('rb') as copy:
            ensure(digest(copy) == item['sha256'], '备份哈希不匹配')
        manifest.append({k: v for k, v in item.items() if k != 'stream'})
    with (folder / 'files.json').open('x') as log:
        json.dump(manifest, log, ensure_ascii=False, indent=2)
        log.flush()
        os.fsync(log.fileno())


def check_backup(folder, items):
    saved = json.loads((folder/'files.json').read_text())
    by_inode = {tuple(i['inode']): i for i in items}
    selected = []
    for index, row in enumerate(saved):
        item = by_inode.get(tuple(row['inode']))
        ensure(item and item['sha256'] == row['sha256'] and item['paths'] == row['paths'],
               '文件已被更新，禁止覆盖新版本')
        with (folder / f'{index:03d}.bin').open('rb') as copy:
            ensure(digest(copy) == item['sha256'], '备份内容未通过验证')
        selected.append(item)
    return selected


def change(items, account, restoring):
    target = [account.pw_uid, account.pw_gid, 0o755] if restoring else [0, 60000 + account.pw_uid, 0o754]
    changed, paths = [], []
    try:
        for item in items:
            s = item['stream']
            ensure(attrs(os.fstat(s.fileno())) == item['before'] and
                   os.fstat(s.fileno()).st_nlink == len(item['paths']), '目标属性发生变化')
            for name in item['paths']:
                check_path(Path(name), s)
                paths.append(name)
            changed.append(item)
            set_attrs(s, target)
        verify_access(account, account.pw_gid, paths, restoring)
        verify_access(account, 60000 + account.pw_uid, paths, True)
        for item in items:
            for name in item['paths']:
                check_path(Path(name), item['stream'])
            ensure(digest(item['stream']) == item['sha256'], '目标内容发生变化')
            signature(Path(item['paths'][0]), item['identity'])
    except BaseException:
        failures = []
        for item in reversed(changed):
            try:
                if attrs(os.fstat(item['stream'].fileno())) != item['before']:
                    set_attrs(item['stream'], item['before'])
            except (ValueError, OSError):
                failures.extend(item['paths'])
        ensure(not failures, f'以下路径需要恢复 {failures}')
        raise


def batches(items, home):
    groups = {}
    for item in items:
        path = Path(item['paths'][0])
        bundle = next((p for p in path.parents if p.name == 'Claude.app'), None)
        if bundle:
            label = 'desktop-user' if home in path.parents else 'desktop-system'
        elif '.quixu' in path.parts:
            label = 'guixu-cli'
        else:
            label = 'bundled-cli'
        groups.setdefault(label, []).append(item)
    for name in ('guixu-cli', 'bundled-cli', 'desktop-user', 'desktop-system'):
        if name in groups:
            yield name, groups[name]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['inspect', 'protect', 'restore'])
    parser.add_argument('--uid', type=int, required=True)
    parser.add_argument('--backup')
    args = parser.parse_args()
    ensure(500 <= args.uid < 2500 and os.stat('/dev/console').st_uid == args.uid, '仅适用于当前桌面用户')
    account = pwd.getpwuid(args.uid)
    ensure(account.pw_dir == '/Users/' + account.pw_name, '非标准用户目录')
    try:
        grp.getgrgid(60000 + args.uid)
    except KeyError:
        pass
    else:
        raise ValueError('专用组已被占用')
    with contextlib.ExitStack() as stack:
        items = inventory(account, stack)
        result = dict(paths=sum(len(i['paths']) for i in items), files=len(items),
                      restricted=sum(i['before'][0] == 0 for i in items))
        if args.action != 'inspect':
            ensure(os.getuid() == os.geteuid() == 0, '需要系统管理员授权')
            os.umask(0o077)
            root = Path('/private/var/root') / f'ClashMonitor-Execution-{args.uid}'
            root.mkdir(mode=0o700, exist_ok=True)
            ensure(root.resolve(strict=True)==root and root.stat().st_uid==0 and
                   stat.S_IMODE(root.stat().st_mode)==0o700, '备份目录权限异常')
            lock = stack.enter_context((root / 'lock').open('a'))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if args.action == 'protect':
                selected = [i for i in items if i['before'][0] != 0]
                failures = []
                for name, batch in batches(selected, Path(account.pw_dir)):
                    folder = Path(tempfile.mkdtemp(prefix=datetime.datetime.now().strftime('%Y%m%d-%H%M%S-'), dir=root))
                    save_backup(folder, batch)
                    print('备份', name, folder, flush=True)
                    try:
                        change(batch, account, False)
                    except (OSError, ValueError, subprocess.SubprocessError) as error:
                        ensure(all(attrs(os.fstat(i['stream'].fileno())) == i['before'] for i in batch),
                               f'批次回滚不完整，请检查备份 {folder}')
                        failures.append((name, str(error)))
                        print('保持原权限', name, str(error), flush=True)
                    else:
                        print('普通启动已拒绝，专用组执行检查通过', name, len(batch), flush=True)
                        (folder/'verified').touch(mode=0o600)
                ensure(not failures, f'以下批次未生效 {failures}')
                result.update(changed=len(selected), restricted=len(items), verified_group=True, ordinary_exec=False)
            else:
                ensure(args.backup and re.fullmatch(r'[0-9]{8}-[0-9]{6}-[a-z0-9_]{8}', args.backup), '指定有效的备份名称')
                folder = root / args.backup
                ensure(folder.resolve(strict=True) == folder, '备份路径异常')
                selected = check_backup(folder, items)
                ensure(all(i['before'][0]==0 for i in selected), '文件权限已变更')
                change(selected, account, True)
                result.update(backup=str(folder), changed=len(selected), action=args.action,
                              restricted=result['restricted'] - len(selected),
                              verified_group=True, ordinary_exec=True)
        print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
