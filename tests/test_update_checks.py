"""Release checks never authorize installations or mutate protection."""
import asyncio
import io
import json
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import desktop_update as desktop
import update_checks


def reply(data, status=200):
    response = io.BytesIO(json.dumps(data).encode())
    response.status = status
    return response


def record(tag='v0.5.32'):
    return dict(tag_name=tag, draft=False, prerelease=False,
                html_url=f'https://github.com/Ray-hola/clash-monitor/releases/tag/{tag}')


class FeedTests(unittest.TestCase):
    def test_tunnel_is_fixed_and_no_fallback_or_redirect(self):
        with patch.object(desktop.http.client, 'HTTPSConnection') as client:
            client.return_value.getresponse.return_value = reply(record())
            self.assertEqual(desktop.monitor_release(55065, Mock()), '0.5.32')
            self.assertEqual(client.call_args.args, ('127.0.0.1', 55065))
            client.return_value.set_tunnel.assert_called_once_with('api.github.com', 443)
            for host, path in [('api.github.com', '/repos/wrong/name/releases/latest'),
                               ('api.github.com.evil.invalid', desktop.STABLE),
                               ('api.github.com', desktop.STABLE + '?token=secret')]:
                with self.assertRaises(desktop.UpdateError), desktop.request(55065, host, path):
                    self.fail('bad host or path')
            self.assertEqual(client.call_count, 1)
        with patch.object(desktop, 'request', return_value=reply({}, 302)) as request:
            with self.assertRaises(desktop.UpdateError):
                desktop.monitor_release(55065, Mock())
            request.assert_called_once()

    def test_bad_tag_draft_premature_or_unexpected_source(self):
        for data in (record('1.2'), record('0.5.34-beta'), dict(record(), draft=True),
                     dict(record(), prerelease=True), dict(record(), html_url='https://example.com/'),
                     None, ['unrelated'], 'a' * 270000):
            with patch.object(desktop, 'request', return_value=reply(data)):
                with self.assertRaises(desktop.UpdateError):
                    desktop.monitor_release(55065, Mock())

    def test_absent_release_is_different_from_inaccessible_repository(self):
        with patch.object(desktop, 'request', side_effect=[reply({}, 404), reply([])]) as request:
            self.assertIsNone(desktop.monitor_release(55065, Mock()))
            self.assertEqual([c.args[2] for c in request.call_args_list], [desktop.STABLE, desktop.RELEASES])
        for code in (403, 404, 429, 503):
            with patch.object(desktop, 'request', side_effect=[reply({}, 404), reply({}, code)]):
                with self.assertRaisesRegex(desktop.UpdateError, str(code)):
                    desktop.monitor_release(55065, Mock())


class ScheduleTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/private/tmp')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        bundle = self.base / 'Claude.app/Contents'
        bundle.mkdir(parents=True)
        (bundle / 'Info.plist').write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier=desktop.runtime.DESKTOP,
            CFBundleExecutable='Claude', CFBundleShortVersionString='19.39161.7')))
        self.lookup = Mock(return_value=self.base / desktop.runtime.MAIN)
        self.app = Mock(desktop_confirmation=None)
        self.app.santa_state.return_value = dict(ok=True)
        self.app.gate.server.sockets = [Mock()]
        self.app.gate.server.sockets[0].getsockname.return_value = ('127.0.0.1', 55065)
        self.app.gate.generation = 1
        self.app.gate.permitted.return_value = True
        self.app.audit_current.return_value = True
        self.center = update_checks.Checks(desktop.Updater())
        self.center.version = '0.5.31'
        self.center.configure('24')
        self.github = self.mock_attr(desktop, 'monitor_release', return_value='0.5.32')
        self.feed = self.mock_attr(desktop, 'latest', return_value=('20.3155.1', 'path'))
        self.download = self.mock_attr(desktop, 'fetch')
        self.clock = self.mock_attr(update_checks.time, 'time', return_value=1000000)

    def mock_attr(self, obj, key, **kwargs):
        mocked = patch.object(obj, key, **kwargs)
        self.addCleanup(mocked.stop)
        return mocked.start()

    def tick(self, manual=False):
        self.center.tick(self.app, self.base, self.lookup, manual=manual)

    async def finish(self):
        await asyncio.gather(*list(self.center.jobs.values()))
        await asyncio.sleep(0)
        self.download.assert_not_called()
        self.app.gate.block.assert_not_called()

    async def test_startup_once_and_daily_manual_deduplication(self):
        self.tick()
        self.tick(manual=True)
        await self.finish()
        self.assertEqual(self.center.desktop.state['phase'], 'available')
        self.assertEqual(self.center.monitor['phase'], 'available')
        self.clock.return_value += 86399
        self.tick()
        self.feed.assert_called_once_with(55065)
        self.github.assert_called_once()
        self.clock.return_value += 1
        self.tick()
        await self.finish()
        self.assertEqual(self.feed.call_count, 2)
        self.assertEqual(self.github.call_count, 2)

    async def test_disabled_and_manual_only_and_frequency(self):
        self.center.configure('0')
        self.tick()
        self.assertFalse(self.center.jobs)
        self.tick(manual=True)
        await self.finish()
        self.assertIsNone(self.center.next_time('desktop'))
        self.center.configure('6')
        self.assertEqual(self.center.next_time('monitor'), self.clock.return_value + 21600)
        self.center.configure('168')
        self.assertEqual(self.center.next_time('desktop'), self.clock.return_value + 604800)
        with self.assertRaises(ValueError):
            self.center.configure('1')

    async def test_postpone_until_protected_and_skip_busy_desktop(self):
        for method in (self.app.gate.permitted, self.app.audit_current, self.app.santa_state):
            before = method.return_value
            method.return_value = {'ok': False} if method is self.app.santa_state else False
            self.tick()
            self.tick(manual=True)
            self.assertFalse(self.center.jobs)
            method.return_value = before
        self.app.desktop_confirmation = Mock()
        self.app.desktop_confirmation.done.return_value = False
        self.tick()
        await self.finish()
        self.feed.assert_not_called()
        self.github.assert_called_once()
        self.app.desktop_confirmation = None
        self.tick()
        await self.finish()
        self.feed.assert_called_once()
        self.github.assert_called_once()

    async def test_issue_does_not_reset_other_result_or_loop(self):
        self.github.side_effect = TimeoutError()
        self.tick()
        await self.finish()
        self.assertEqual(self.center.monitor['phase'], 'failed')
        self.assertEqual(self.center.desktop.state['phase'], 'available')
        for seconds in (900, 3600, 86400):
            self.assertEqual(self.center.next_time('monitor'), self.clock.return_value + seconds)
            self.clock.return_value += seconds - 1
            self.tick()
            await self.finish()
            calls = self.github.call_count
            self.clock.return_value += 1
            self.tick()
            await self.finish()
            self.assertEqual(self.github.call_count, calls + 1)
        self.assertEqual(self.feed.call_count, 2)

    async def test_gateway_change_invalidates_pending_results(self):
        self.tick()
        self.app.gate.generation += 1
        await self.finish()
        self.assertEqual(self.center.monitor['phase'], 'failed')
        self.assertEqual(self.center.desktop.state['phase'], 'failed')
        self.feed.assert_not_called()

    async def test_empty_release_correctly_reported(self):
        self.github.return_value = None
        self.tick()
        await self.finish()
        self.assertEqual(self.center.monitor['phase'], 'empty')
        self.assertEqual(self.center.desktop.state['phase'], 'available')
        self.assertEqual(self.center.failures['monitor'], 0)

    async def test_lookup_exception_cannot_escape_to_gateway(self):
        self.lookup.side_effect = RuntimeError('test failure')
        self.tick()
        await self.finish()
        self.assertEqual(self.center.desktop.state['phase'], 'failed')
        self.assertEqual(self.center.monitor['phase'], 'available')
        self.assertEqual(self.center.next_time('desktop'), self.clock.return_value + 900)
