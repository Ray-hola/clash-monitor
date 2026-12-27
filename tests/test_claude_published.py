import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'Sources'))
import claude_published as published
import claude_runtime as runtime


class PublishedTests(unittest.TestCase):
    def test_only_link_identical_build_and_preserve_rollback(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            root = Path(folder)
            cache = root / 'desktop-code'
            bundle = cache / '2.1.308/0000aaaa/claude.app'
            original = bundle / published.EXE
            original.parent.mkdir(parents=True)
            original.write_bytes(b'official')
            key = original.stat().st_ino
            read_only = root / 'verified' / published.digest(original) / 'claude.app' / published.EXE
            read_only.parent.mkdir(parents=True)
            read_only.write_bytes(b'official')
            with patch.object(runtime, 'protected_directory', return_value=root), \
                    patch.object(published.policy, 'root', return_value=root), \
                    patch.object(published.policy, 'public', return_value=root / 'verified'), \
                    patch.object(published.policy, 'validate_public', return_value=root / 'verified'), \
                    patch.object(published, 'validate', side_effect=lambda p, uid: p), \
                    patch.object(runtime, 'verify') as verify:
                published.link_bundles(cache, 501)
                self.assertEqual(original.resolve(), read_only)
                verify.assert_called_once_with(read_only, runtime.CLI)
                published.link_bundles(cache, 501)
                published.link_bundles(cache, 501, restore=True)
                self.assertFalse(bundle.is_symlink())
                self.assertEqual(original.stat().st_ino, key)
                original.write_bytes(b'updated')
                published.link_bundles(cache, 501)
                self.assertFalse(bundle.is_symlink())
                self.assertEqual(original.read_bytes(), b'updated')

    def test_user_writable_or_directly_executable_snapshot_is_never_accepted(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            path = Path(folder) / 'claude.exe'
            path.touch(mode=0o755)
            with patch.object(published.policy, 'validate_public', return_value=Path(folder)):
                for mode in (0o755, 0o777, 0o754):
                    path.chmod(mode)
                    with self.assertRaises(ValueError):
                        published.validate(path, os.getuid())

    def test_denial_receipt_requires_correct_reason_team_pid_and_path(self):
        match = runpy.run_path(str(PROJECT / 'scripts/verify-santa.py'))['match_denials']
        record = b'action=EXEC|decision=DENY|reason=SIGNINGID|teamid=Q6L2SF6YDW|pid=12|path=/sample|args=--version\n'
        expected = {(b'12', b'/sample')}
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'santa.log'
            for original, other in [(b'DENY', b'ALLOW'), (b'SIGNINGID', b'OTHER'), (b'Q6L2SF6YDW', b'x'),
                                    (b'pid=12', b'pid=121'), (b'/sample', b'/different')]:
                log.write_bytes(record.replace(original, other))
                self.assertFalse(match(log, expected))
            log.write_bytes(record)
            self.assertEqual(match(log, expected), expected)
