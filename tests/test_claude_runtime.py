import os
from pathlib import Path
import stat
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'Sources'
sys.path.insert(0, str(SOURCE))
import claude_runtime as runtime


class SnapshotTests(unittest.TestCase):
    def test_reject_bad_directory_group_owner_permissions_and_link(self):
        folder = Path('/Users/test')
        with patch('pathlib.Path.lstat') as info:
            for uid, gid, mode in [(501, 60501, 0o40770), (0, 20, 0o40770),
                                   (0, 60501, 0o40771), (0, 60501, stat.S_IFLNK | 0o770)]:
                info.return_value = SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)
                self.assertFalse(runtime.restricted(folder, 501))
            info.return_value = SimpleNamespace(st_uid=0, st_gid=60501, st_mode=0o40770)
            self.assertTrue(runtime.restricted(folder, 501))
        with patch.object(runtime, 'restricted', return_value=True), patch('os.getegid', return_value=20), self.assertRaises(ValueError):
            runtime.protected_directory()

    def test_no_policy_no_relocation(self):
        with patch.object(runtime, 'protected_directory', return_value=None):
            with runtime.cli_snapshot('cli') as p:
                self.assertEqual(p, 'cli')

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS copy semantics')
    def test_signed_snapshot_rechecked_after_atomic_replacement(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp, \
             patch.object(runtime, 'protected_directory', return_value=Path(tmp)), \
             patch.object(runtime, 'verify') as signature:
            path = Path(tmp) / 'download'
            path.write_bytes(b'v1')
            path.chmod(0o755)
            with runtime.cli_snapshot(str(path)) as old:
                update = path.with_suffix('.upgrade')
                update.write_bytes(b'v2')
                update.chmod(0o755)
                update.replace(path)
                with runtime.cli_snapshot(str(path)) as new:
                    self.assertEqual(Path(new).read_bytes(), b'v2')
                    self.assertEqual(Path(old).read_bytes(), b'v1')
                    self.assertEqual(signature.call_args.args, (Path(new), runtime.CLI))
            self.assertEqual(list(Path(tmp).iterdir()), [path])
            signature.side_effect = ValueError('invalid')
            with self.assertRaises(ValueError), runtime.cli_snapshot(str(path)):
                self.fail('ran an untrusted binary')
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    @unittest.skipUnless(sys.platform == 'darwin', 'macOS copy semantics')
    def test_downloaded_app_preserves_info_plist(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp, \
             patch.object(runtime, 'protected_directory', return_value=Path(tmp)), \
             patch.object(runtime, 'verify') as verify:
            path = Path(tmp) / 'download.app/Contents/MacOS/claude'
            path.parent.mkdir(parents=True)
            path.touch(mode=0o755)
            (path.parents[1] / 'Info.plist').write_bytes(b'sealed')
            with runtime.cli_snapshot(str(path)) as new:
                self.assertEqual((Path(new).parents[1] / 'Info.plist').read_bytes(), b'sealed')
                verify.assert_called_once_with(Path(new), runtime.CLI)

    def test_desktop_rechecks_bundle_and_rejects_swap(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp, patch.object(runtime, 'verify') as verify:
            binary = Path(tmp) / runtime.MAIN
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'v1')
            runtime.verify_desktop(binary)
            verify.assert_called_once_with(binary.parents[2], runtime.DESKTOP)
            other = binary.with_name('v2')
            other.write_bytes(b'v2')
            verify.side_effect = lambda *_: other.replace(binary)
            with self.assertRaisesRegex(ValueError, '发生更新'):
                runtime.verify_desktop(binary)
            binary.unlink()
            binary.symlink_to('/bin/sh')
            with self.assertRaises(ValueError):
                runtime.verify_desktop(binary)
