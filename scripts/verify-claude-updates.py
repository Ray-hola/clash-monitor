#!/usr/bin/python3 -I
"""Offline APFS upgrade trial. No production path, application or rule is changed."""
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import claude_updates as updates
import claude_published as published
import santa_policy as policy


def check(value, detail):
    if not value:
        raise RuntimeError(detail)


def test_paths(base):
    policy.root = lambda _: base / 'runtime'
    policy.public = lambda _: base / 'verified'


def trial(uid, base, builds, native):
    gid = 60000 + uid
    home = base / 'user'
    production_root, production_public, audit = policy.root, policy.public, policy.audit
    def check_policy(account):
        with patch.object(policy, 'root', production_root), patch.object(policy, 'public', production_public):
            return audit(account)
    test_paths(base)
    for path, owner, group, mode in [(home, uid, gid, 0o700), (policy.root(uid), 0, gid, 0o770),
                                    (policy.public(uid), 0, 0, 0o755)]:
        path.mkdir()
        os.chown(path, owner, group)
        path.chmod(mode)
    cache = policy.root(uid) / 'desktop-code'
    link = home / 'Library/Application Support/Claude/claude-code'
    incoming = cache / '2.1.100/1234abcd/claude.app'
    dest = home / published.NATIVE

    def protected(*cmd):
        subprocess.run(list(map(str, cmd)), user=uid, group=gid, extra_groups=[gid],
                       env={'HOME': str(home), 'PATH': '/bin:/usr/bin'}, cwd='/', timeout=30, check=True)
    protected('/bin/mkdir', '-p', link.parent, incoming.parent, dest.parent)
    protected('/bin/ln', '-s', cache, link)
    protected('/bin/cp', '-c', native, dest)
    # Keep the installed policy intact. Route only the child process in this
    # offline fixture back through the test namespace after dropping UID/GID.
    monitor = updates.Monitor(uid, home)
    monitor.lease = time.monotonic() + 120
    original_scan = updates.candidates
    def scan(*args):
        for kind, path in original_scan(*args):
            if kind in ('bundle', 'native'):
                yield kind, path

    def settle(expect_error=False):
        monitor.tick()
        check(monitor.pending, 'changed candidate was not detected')
        deadline = time.monotonic() + 22
        while monitor.pending and not monitor.failed and time.monotonic() < deadline:
            time.sleep(updates.INTERVAL)
            monitor.tick()
            print(monitor.result['detail'], flush=True)
        check(not monitor.pending or monitor.failed, 'update did not finish')
        check(bool(monitor.failed) == expect_error, 'unexpected result ' + str(monitor.failed))

    def stage(source):
        staged = incoming.with_name('incoming.app')
        protected('/bin/cp', '-cRP', source, staged)
        if incoming.exists():
            import claude_runtime
            claude_runtime._swap(staged, incoming)
            if staged.is_symlink():
                staged.unlink()
            else:
                shutil.rmtree(staged)
        else:
            staged.rename(incoming)

    with patch.object(updates, '__file__', str(Path(__file__).resolve())), \
         patch.object(updates, 'candidates', scan), patch.object(policy, 'audit', check_policy):
        settle()
        binary = published.lookup(dest, uid)
        check(binary and binary.stat().st_mode & 0o777 == 0o754, 'native publication failed')
        # A partially written app and a different signed program must be rejected.
        protected('/bin/mkdir', '-p', incoming / 'Contents/MacOS')
        protected('/bin/cp', '/usr/bin/true', incoming / published.EXE)
        settle(True)
        check(not incoming.is_symlink(), 'partial bundle linked')
        protected('/bin/cp', '-c', builds[0] / 'Contents/Info.plist', incoming / 'Contents/Info.plist')
        protected('/bin/cp', '-cRP', builds[0] / 'Contents/_CodeSignature', incoming / 'Contents/_CodeSignature')
        settle(True)
        check(len(list(policy.public(uid).iterdir())) == 1, 'unverified publication')
        for version in builds:
            stage(version)
            settle()
            expected = policy.public(uid) / version.parent.name / 'claude.app'
            check(incoming.is_symlink() and incoming.resolve() == expected,
                  f'link mismatch {incoming.resolve()} vs {expected}')
            binary = published.validate(expected / published.EXE, uid)
            check(published.digest(binary) == version.parent.name, 'digest mismatch')
            check((incoming.with_name('.clash-monitor-original') / published.EXE).is_file(), 'original lost')
            denied = subprocess.run(['/bin/test', '-x', str(binary)], user=uid, group=pwd.getpwuid(uid).pw_gid,
                                    extra_groups=[], cwd='/')
            check(denied.returncode == 1, 'normal account can execute')
            print('verified snapshot', version.parent.name[:12], 'ordinary exec denied', flush=True)
        check(len(list(incoming.parent.glob('.clash-monitor-previous-*'))) == 1, 'first backup lost')
        # Remove only the test copy from the isolated, root-owned scratch tree.
        expected.parent.rename(base / 'held-snapshot')
        settle()
        check(incoming.resolve(strict=True) == expected, 'missing snapshot was not restored')
        check(published.digest(expected / published.EXE) == expected.parent.name, 'restore mismatch')
        with patch.object(published, '_publish', side_effect=AssertionError('unexpected publication')):
            monitor.tick()
            check(not monitor.failed and not monitor.pending, 'idle recheck was not cheap')
    print('PASS two signed releases, incomplete and wrong binary, native CLI, backup and idle', flush=True)


if __name__ == '__main__':
    if os.geteuid():
        # Only reachable in the already unprivileged linker child.
        test_paths(Path.home().parent)
        sys.exit(updates.run_user(sys.argv[1:]))
    uid = os.stat('/dev/console').st_uid
    check(500 <= uid < 2500, 'no desktop account')
    print(policy.audit(uid), flush=True)
    public = policy.validate_public(uid)
    samples = sorted(public.glob('*/claude.app'))
    standalone = Path(pwd.getpwuid(uid).pw_dir) / published.NATIVE
    check(len(samples) >= 2 and standalone.is_file(), 'two signed CLI releases required')
    with tempfile.TemporaryDirectory(prefix='clash-update-trial-', dir='/private/tmp') as folder:
        base = Path(folder)
        base.chmod(0o751)
        trial(uid, base, samples[:2], standalone)
