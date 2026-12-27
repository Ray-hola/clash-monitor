import contextlib
import importlib.util
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'directories', Path(__file__).resolve().parents[1] / 'scripts/claude-directories.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


@unittest.skipUnless(sys.platform == 'darwin', 'macOS directory ACL')
class DirectoryTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.stack = stack
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/private/tmp')))
        self.account = pwd.getpwuid(os.getuid())
        self.path = self.home / 'snapshot'
        self.path.mkdir(mode=0o700)
        self.fd = stack.enter_context(policy.directory(self.path))
        self.before = policy.metadata(self.fd)

    def test_reject_redirect_and_ancestor_symlink(self):
        alias = self.home / 'alias'
        alias.symlink_to(self.home)
        with self.assertRaises(OSError), policy.directory(alias / 'snapshot'):
            self.fail()
        self.path.rename(self.home / 'replacement')
        self.path.mkdir()
        with self.assertRaises(ValueError):
            policy.bound(self.path, self.fd)

    def test_deny_rename_does_not_block_atomic_updates_inside(self):
        with patch('os.fchown'):
            try:
                policy.change(self.fd, dict(self.before, acl=[policy.DENY_DELETE]))
                with self.assertRaises(PermissionError):
                    self.path.rename(self.home / 'displaced')
                new, old = self.path / 'new', self.path / 'old'
                old.touch()
                new.write_text('updated')
                new.replace(old)
                self.assertEqual(old.read_text(), 'updated')
            finally:
                policy.change(self.fd, self.before)
        self.assertEqual(policy.metadata(self.fd), self.before)

    def test_existing_acl_unknown_package_and_unverified_file_rejected(self):
        (self.path / 'unrelated').mkdir()
        with self.assertRaises(ValueError), patch.object(policy, 'signed') as sign:
            policy.validate_contents('guixu-code', self.path, self.fd)
        sign.assert_not_called()
        with self.assertRaises(ValueError):
            policy.signed(Path('/usr/bin/true'), policy.CLI)
        policy.at(self.fd, '/bin/chmod', '+a', 'everyone deny delete')
        try:
            with patch.object(policy, 'locations', return_value={'desktop': self.path}), self.assertRaises(ValueError):
                policy.inspect(self.account, self.stack)
        finally:
            policy.at(self.fd, '/bin/chmod', '-a', 'everyone deny delete')

    def test_rollback_on_negative_control_failure(self):
        plan = {'desktop-code': (self.path, self.fd, self.before, [])}
        new = policy.locked(self.before, self.account.pw_uid)
        with patch.object(policy, 'metadata', side_effect=[self.before, new]), \
             patch.object(policy, 'change') as change, \
             patch.object(policy, 'exercise', side_effect=ValueError('unsafe')):
            with self.assertRaisesRegex(ValueError, 'unsafe'):
                policy.apply(self.account, plan)
            self.assertEqual([call.args[1] for call in change.call_args_list], [new, self.before])

    def test_negative_probe_requires_real_exec_denial(self):
        exe = Path('/usr/bin/true')
        policy.exec_probe(exe, True)
        with self.assertRaises(ValueError):
            policy.exec_probe(exe, False)
        with self.assertRaises(FileNotFoundError):
            policy.exec_probe(self.path / 'missing', False)
        with patch('subprocess.run', side_effect=PermissionError(13, 'denied')):
            policy.exec_probe(exe, False)
