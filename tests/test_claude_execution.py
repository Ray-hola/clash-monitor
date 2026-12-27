import importlib.util
import os
from pathlib import Path
import pwd
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'claude_execution', Path(__file__).resolve().parents[1] / 'scripts/claude-execution.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class ExecutionPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.account = pwd.getpwuid(os.getuid())
        self.file = self.root / 'sample'
        self.file.write_bytes(b'synthetic file')
        self.file.chmod(0o755)
        stream = self.file.open('rb')
        self.addCleanup(stream.close)
        self.row = dict(paths=[str(self.file)], stream=stream, identity=policy.CLI,
                        inode=list(policy.key(self.file.stat())), before=policy.attrs(self.file.stat()),
                        sha256=policy.digest(stream))

    def test_verified_non_executable_backup_and_reject_changes(self):
        policy.save_backup(self.root, [self.row])
        self.assertEqual(policy.check_backup(self.root, [self.row]), [self.row])
        self.assertFalse((self.root / '000.bin').stat().st_mode & 0o111)
        with self.assertRaises(ValueError):
            policy.check_backup(self.root, [{**self.row, 'inode': [0, 1]}])
        (self.root / '000.bin').write_bytes(b'changed')
        with self.assertRaises(ValueError):
            policy.check_backup(self.root, [self.row])

    def test_unknown_hard_link_stops_before_any_change(self):
        os.link(self.file, self.root / 'second')
        with self.assertRaises(ValueError), patch.object(policy, 'set_attrs') as setter:
            try:
                policy.change([self.row], self.account, False)
            finally:
                setter.assert_not_called()

    def test_reject_changed_target(self):
        self.file.rename(self.root / 'original')
        self.file.symlink_to(self.root / 'original')
        with self.assertRaises(ValueError):
            policy.check_path(self.file, self.row['stream'])

    def test_denied_write_does_not_retry_unchanged_file(self):
        with patch.object(policy, 'set_attrs', side_effect=PermissionError('system denied')) as setter:
            with self.assertRaisesRegex(PermissionError, 'system denied'):
                policy.change([self.row], self.account, False)
            self.assertEqual(setter.call_count, 1)

    def test_failed_access_probe_restores_original_attributes(self):
        state = self.row['before']
        calls = []
        def apply(stream, target):
            nonlocal state
            state = target
            calls.append(state)
        with patch.object(policy, 'attrs', side_effect=lambda info: state), \
             patch.object(policy, 'set_attrs', side_effect=apply), \
             patch.object(policy, 'verify_access', side_effect=ValueError('test failure')):
            with self.assertRaisesRegex(ValueError, 'test failure'):
                policy.change([self.row], self.account, False)
        self.assertEqual(calls, [[0, 60000 + self.account.pw_uid, 0o754], self.row['before']])

    def test_independent_scope_of_each_batch(self):
        files = ['.quixu/cli-packages/claude/cli', 'Library/Claude/claude.app/Contents/MacOS/claude',
                 'Applications/Claude.app/Contents/MacOS/Claude', '/Applications/Claude.app/Contents/MacOS/Claude']
        rows = [{'paths': [str(self.root / name)]} for name in files]
        batches = list(policy.batches(rows, self.root))
        self.assertEqual([name for name, _ in batches],
                         ['guixu-cli', 'bundled-cli', 'desktop-user', 'desktop-system'])
        self.assertTrue(all(len(items) == 1 for _, items in batches))
