import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import claude_updates as updates
import claude_published as published
import guard


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir='/private/tmp')
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.native = self.base / 'claude.exe'
        self.native.write_bytes(b'first')
        self.monitor = updates.Monitor(501, self.base)
        self.tick = self.monitor.tick
        self.clock = self.replace(updates.time, 'monotonic', return_value=100)
        self.allowed = self.replace(self.monitor, 'allowed', return_value=True)
        self.scan = self.replace(updates, 'candidates', return_value=[('native', self.native)])
        self.audit = self.replace(updates.policy, 'audit')
        self.review = self.replace(updates, 'review', return_value=('success', None))

    def replace(self, target, key, **kwargs):
        p = patch.object(target, key, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def advance(self, seconds=1):
        self.clock.return_value += seconds
        self.tick()

    def test_wait_for_stability_and_skip_unchanged_files(self):
        self.tick()
        self.native.write_bytes(b'partial')
        self.advance()
        self.advance(0.4)
        self.review.assert_not_called()
        self.advance()
        for _ in range(30):
            self.advance()
        self.review.assert_called_once()
        self.audit.assert_called_once_with(501)
        self.assertTrue(self.monitor.result['ok'])
        with self.native.with_suffix('.new').open('wb') as f:
            f.write(b'partial')
        self.native.with_suffix('.new').replace(self.native)
        self.advance()
        self.advance()
        self.assertEqual(self.review.call_count, 2)

    def test_failure_retries_on_backoff_and_resets_for_new_content(self):
        self.review.side_effect = [ValueError('invalid'), ValueError('invalid'), ('recovered', None)]
        self.tick()
        self.advance()
        self.assertFalse(self.monitor.result['ok'])
        self.advance()
        self.assertEqual(self.review.call_count, 1)
        self.advance()
        self.assertIn('5 秒', self.monitor.result['detail'])
        self.native.write_bytes(b'complete, new release')
        self.advance()
        self.advance()
        self.assertTrue(self.monitor.result['ok'])
        self.assertEqual(self.review.call_count, 3)

    def test_failed_santa_or_expired_pf_lease_prevents_publication(self):
        self.tick()
        self.audit.side_effect = ValueError('Santa unavailable')
        self.advance()
        self.review.assert_not_called()
        self.assertFalse(self.monitor.result['ok'])
        self.audit.side_effect = None
        self.allowed.return_value = False
        self.advance(300)
        self.review.assert_not_called()
        self.allowed.return_value = True
        self.advance()
        self.review.assert_called_once()

    def test_swap_during_review_is_never_marked_complete(self):
        def change(uid, home, kind, path, current):
            path.write_bytes(b'changed while verifying')
            self.assertFalse(current())
            return 'old', None
        self.review.side_effect = change
        self.tick()
        self.advance()
        self.assertTrue(self.monitor.pending)
        self.review.side_effect = None
        self.advance()
        self.advance()
        self.assertFalse(self.monitor.pending)
        self.assertEqual(self.review.call_count, 2)

    def test_one_bad_build_does_not_suppress_other_versions(self):
        other = self.base / 'other'
        other.mkdir()
        self.scan.return_value.append(('bundle', other))
        self.review.side_effect = [ValueError('unsigned'), ('ok', None)]
        self.tick()
        self.advance()
        self.assertEqual(self.review.call_count, 2)
        self.assertFalse(self.monitor.result['ok'])
        self.scan.return_value.pop(0)
        self.advance()
        self.assertTrue(self.monitor.result['ok'])


class SafetyTests(unittest.TestCase):
    def test_link_task_never_runs_as_administrator(self):
        with patch.object(subprocess, 'run', return_value=Mock(returncode=0)) as run:
            updates.user_task(501, Path('/Users/example'), 'link', '2.1.1', '12345678', '0' * 64)
            opts = run.call_args.kwargs
            self.assertEqual((opts['user'], opts['group'], opts['extra_groups']), (501, 60501, [60501]))
            self.assertEqual(opts['stdin'], subprocess.DEVNULL)
            self.assertNotIn('shell', opts)

    def test_reject_unrecognized_link_target(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            path = Path(folder) / 'claude.app'
            path.symlink_to('/usr/bin')
            for kind in ('bundle', 'native'):
                with self.assertRaises(ValueError):
                    updates.review(501, Path(folder), kind, path, lambda: True)

    def test_missing_published_native_fails_closed_at_deadline(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'cli'
            path.write_bytes(b'new')
            with patch.object(published.policy, 'configured', return_value=True), \
                 patch.object(published.policy, 'public', return_value=Path(folder)), \
                 patch.object(published.policy, 'validate_public', return_value=Path(folder)), \
                 patch.object(published.time, 'monotonic', side_effect=[1, 13]):
                with self.assertRaisesRegex(ValueError, '安全复核'):
                    published.lookup(path, 501, wait=10)

    def test_update_problem_does_not_drop_an_existing_session(self):
        app = guard.Application()
        app.gate = guard.Gate(7893)
        app.firewall_ok = True
        with patch('guard.firewall_watch.now', return_value=10), \
             patch.object(app, 'audit_current', return_value=True), \
             patch.object(app, 'audit_failed') as failed:
            app.audit_sample({'ok': True, 'count': 1, 'checked': 9.9,
                              'updates': {'ok': False, 'detail': 'incomplete download'}})
            failed.assert_not_called()
            self.assertTrue(app.firewall_ok)
            self.assertFalse(app.claude_updates['ok'])
