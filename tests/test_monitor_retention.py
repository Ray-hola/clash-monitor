import os
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import monitor_retention as retention


class RetentionTests(unittest.TestCase):
    def make_set(self, folder, version):
        for name, (identity, exe) in retention.APPS.items():
            path = folder / name / 'Contents'
            path.mkdir(parents=True)
            (path / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleIdentifier=identity, CFBundleExecutable=exe, CFBundleShortVersionString=version)))
        return folder

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/private/tmp')
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.build = self.make_set(self.home / 'build', '0.5.30')
        self.apps = self.make_set(self.home / 'Applications', '0.5.30')
        self.root = self.home / 'Library/Application Support/ClashForClaude/backups'
        self.keep = self.make_set(self.root / '20261221-120001-install', '0.5.29')
        self.discard = self.make_set(self.root / '20261220-090000-install', '0.5.28')

    @patch('monitor_retention.subprocess.run')
    def test_preserves_unrelated_invalid_and_live_bundles(self, run):
        run.return_value.configure_mock(returncode=1, stdout='', stderr='')
        odd = self.make_set(self.root / '20261219-110001-install', '0.5.25')
        (odd / 'unrelated').touch()
        outside = self.make_set(self.home / 'other', '0.5.22')
        (self.root / '20261218-000001-install').symlink_to(outside)
        live = self.make_set(self.root / '20261217-120000-install', '0.5.21')
        with patch('monitor_retention.subprocess.check_output', return_value=str(live) + '/Clash Monitor.app/Contents/MacOS/ClashForClaude'):
            retention.prune(self.home, self.build)
        self.assertFalse(self.discard.exists())
        for path in (odd, outside, live, self.keep):
            self.assertTrue(path.is_dir())

    @patch('monitor_retention.subprocess.check_output')
    @patch('monitor_retention.subprocess.run')
    def test_keep_actual_running_version_when_ps_shows_original_path(self, run, ps):
        exe = 'Clash Monitor.app/Contents/MacOS/ClashForClaude'
        ps.return_value = str(self.apps / exe)
        run.return_value.configure_mock(returncode=1, stderr='',
                                        stdout=f'p790\nftxt\nn{self.discard / exe}\n')
        retention.prune(self.home, self.build)
        self.assertTrue(self.discard.is_dir())
        self.assertFalse(self.keep.exists())
        self.assertIn(str(self.discard / exe), run.call_args.args[0])

    @patch('monitor_retention.subprocess.run')
    def test_uncertain_running_paths_skip_cleanup(self, run):
        run.return_value.configure_mock(returncode=1, stderr='missing permission', stdout='')
        retention.prune(self.home, self.build)
        self.assertTrue(self.discard.is_dir())
        self.assertTrue(self.keep.is_dir())

    @patch('monitor_retention.subprocess.run')
    def test_no_cleanup_if_install_incomplete(self, _):
        (self.apps / 'Claude Gateway.app/Contents/Info.plist').unlink()
        with self.assertRaises(OSError):
            retention.prune(self.home, self.build)
        self.assertTrue(self.discard.is_dir())
        self.assertTrue(self.keep.is_dir())
