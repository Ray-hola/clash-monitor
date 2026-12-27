#!/usr/bin/python3 -I
"""Verify ordinary macOS exec decisions on new, renamed and replaced signed copies."""
import argparse
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import claude_runtime as runtime


def match_denials(log, expected):
    # Read only a bounded tail of the local log. Never print arguments, store
    # unrelated events or treat a signal without a Santa decision as proof.
    found = set()
    with log.open('rb') as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - 4 * 1024 * 1024))
        for line in stream:
            if b'action=EXEC|decision=DENY|reason=SIGNINGID|' not in line:
                continue
            fields = line.split(b'|args=', 1)[0].rstrip().split(b'|')
            if b'teamid=Q6L2SF6YDW' not in fields:
                continue
            record = dict(x.split(b'=', 1) for x in fields if b'=' in x)
            path = record.get(b'path', b'')
            pid = record.get(b'pid', b'')
            if (pid, path) in expected:
                found.add((pid, path))
    return found


def confirm_denials(expected):
    log = Path('/var/db/santa/santa.log')
    deadline = time.monotonic() + 12
    while expected:
        expected -= match_denials(log, expected)
        if expected and time.monotonic() >= deadline:
            raise RuntimeError(f'{len(expected)} 条启动未取得匹配的 Santa 签名拒绝记录')
        if expected:
            time.sleep(0.5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--baseline', action='store_true')
    args = parser.parse_args()
    if not os.getuid() or os.getgid() == 60000 + os.getuid():
        raise ValueError('请用普通桌面用户执行验证')
    home = Path.home()
    standalone = home / '.quixu/cli-packages/claude/node_modules/@anthropic-ai/claude-code/bin/claude.exe'
    try:
        bundled = sorted((home / 'Library/Application Support/Claude/claude-code').glob('*/*/claude.app'))
    except PermissionError:
        bundled = sorted(runtime.santa_policy.public(os.getuid()).glob('*/claude.app'))
    app = Path('/Applications/Claude.app')
    if not (app.is_dir() and standalone.is_file()):
        raise RuntimeError('需要独立 CLI 和桌面端作为测试样本')
    if len(bundled) < 2:
        print(f'普通用户可读取的内置版本有 {len(bundled)} 个。已接入专用目录时请另运行 claude-cache.py verify。')
    denied = set()
    with tempfile.TemporaryDirectory(dir='/private/tmp', prefix='cm-check-') as tmp:
        base = Path(tmp)
        probe = base / 'probe'
        env = os.environ.copy()
        env.pop('SDKROOT', None)
        sdk = subprocess.check_output(['/bin/bash', str(Path(__file__).with_name('macos-sdk.sh'))], env=env, text=True).strip()
        subprocess.run(['/usr/bin/xcrun', 'clang', '-isysroot', sdk, '-Wall', '-Werror',
                        str(Path(__file__).with_name('test-santa-exec.c')), '-o', str(probe)], env=env, check=True)
        def expect(label, target, control=False):
            if not os.access(target, os.X_OK):
                raise RuntimeError('样本文件没有普通执行权限')
            decision = 'allow' if control or args.baseline else 'deny'
            result = subprocess.run([str(probe), decision, str(target)], capture_output=True, text=True, timeout=18)
            print(label, decision, result.stdout.strip(), flush=True)
            result.check_returncode()
            if decision == 'deny':
                match = re.fullmatch(r'kernel kill pid=(\d+)', result.stdout.strip())
                if not match:
                    raise RuntimeError('未取得进程号，无法确认 Santa 判定')
                denied.add((match.group(1).encode(), os.fsencode(target)))
        def clone(src, dest):
            subprocess.run(['/bin/cp','-cRP',str(src),str(dest)], check=True, timeout=45)
        expect('system control',Path('/usr/bin/true'),True)
        download = base / 'claude'
        clone(standalone,download)
        download.chmod(0o755)
        runtime.verify(download, runtime.CLI)
        expect('new native CLI',download)
        renamed = download.rename(base/'new-name')
        expect('renamed CLI',renamed)
        second = base/'latest'
        clone(standalone,second)
        second.chmod(0o755)
        second.replace(renamed)
        expect('atomic CLI replacement',renamed)
        desktop = base / 'Claude.app'
        clone(app, desktop)
        exe = desktop / 'Contents/MacOS/Claude'
        exe.chmod(0o755)
        runtime.verify_desktop(exe)
        expect('new Desktop',exe)
        moved = desktop.rename(base / 'Renamed.app')
        expect('renamed Desktop',moved/'Contents/MacOS/Claude')
        replacement = base / 'update'
        clone(app/'Contents/MacOS/Claude',replacement)
        replacement.chmod(0o755)
        replacement.replace(moved/'Contents/MacOS/Claude')
        expect('atomic Desktop replacement',moved/'Contents/MacOS/Claude')
        helper = moved/'Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper'
        helper.chmod(0o755)
        expect('Electron helper',helper)
        for n,source in enumerate(bundled[-2:]):
            sample = base / 'updated-cli.app'
            clone(source,sample)
            cli = sample/'Contents/MacOS/claude'
            cli.chmod(0o755)
            runtime.verify(cli,runtime.CLI)
            expect('CLI build ' + runtime.claude_published.digest(cli)[:12],cli)
            sample.rename(base / f'build-{n}.app')
        expect('system after',Path('/usr/bin/true'),True)
        if denied:
            confirm_denials(denied.copy())
            print('Santa SIGNINGID denials confirmed', len(denied))
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen()
            listener.settimeout(3)
            with socket.create_connection(listener.getsockname(),timeout=3) as client, listener.accept()[0] as peer:
                client.sendall(b'normal')
                if peer.recv(6) != b'normal':
                    raise RuntimeError('普通身份本地 TCP 对照失败')
        print('ordinary user TCP control passed')


if __name__ == '__main__':
    main()
