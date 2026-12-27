#!/usr/bin/python3 -I
"""One-time migration or rollback of the Desktop-managed CLI cache."""
import argparse
import grp
import os
from pathlib import Path
import pwd
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('protect', 'restore', 'verify'))
    parser.add_argument('--uid', type=int, required=True)
    args = parser.parse_args()
    uid = args.uid
    if not (os.getuid() == os.geteuid() == 0 and 500 <= uid < 2500
            and uid == os.stat('/dev/console').st_uid):
        raise ValueError('仅支持当前登录账号的管理员操作')
    account = pwd.getpwuid(uid)
    gid = 60000 + uid
    try:
        grp.getgrgid(gid)
    except KeyError:
        pass
    else:
        raise ValueError('专用组已被占用')
    home = Path(account.pw_dir)
    source = Path(__file__).resolve().parents[1] / 'Sources'
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH='/usr/bin:/bin:/usr/sbin:/sbin',
                      USER=account.pw_name, LOGNAME=account.pw_name)
    os.setgroups([gid])
    os.setgid(gid)
    os.setuid(uid)
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
        raise ValueError('切换到受保护身份失败')
    os.chdir(home)
    sys.path.insert(0, str(source))
    import claude_runtime as runtime
    root = runtime.protected_directory()
    if root != runtime.santa_policy.root(uid):
        raise ValueError('Santa 目录未就绪')
    cache = home / 'Library/Application Support/Claude/claude-code'
    with (root / '.desktop-lock').open('a') as lock:
        runtime.fcntl.flock(lock, runtime.fcntl.LOCK_EX | runtime.fcntl.LOCK_NB)
        if args.action != 'verify':
            runtime.bind_desktop_cache(restore=args.action == 'restore')
            print('Claude Desktop CLI 目录切换完成', args.action, flush=True)
            if args.action == 'restore':
                return
        if cache.resolve(strict=True) != root / 'desktop-code':
            raise ValueError('目录核验失败')
        samples = sorted(cache.glob('*/*/claude.app/Contents/MacOS/claude'))
        for exe in samples:
            if exe.resolve(strict=True) != root / 'desktop-code' / exe.relative_to(cache):
                runtime.claude_published.validate(exe.resolve(strict=True), uid)
            runtime.fingerprint(exe)
            runtime.verify(exe, runtime.CLI)
            # No credentials, no external traffic, no file writes or updater.
            res = subprocess.run(['/usr/bin/sandbox-exec', '-p',
                                  '(version 1)(allow default)(deny network*)(deny file-write*)',
                                  str(exe), '--version'], timeout=20, capture_output=True, text=True)
            if res.returncode or not res.stdout.startswith(exe.parts[-6] + ' '):
                raise ValueError('受保护内置 CLI 验证失败 ' + str(res.returncode))
            print('已核验 Desktop 内置 CLI', exe.parts[-6], flush=True)
        print('验证完成', len(samples), flush=True)


if __name__ == '__main__':
    main()
