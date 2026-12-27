import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import guard
import leak_monitor as lm


class Observations(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.monitor = lm.Monitor()
        self.gate = guard.Gate(7893)
        self.port = await self.gate.start()
        self.addAsyncCleanup(self.gate.close)
        self.gate.healthy()

    async def test_startup_only_after_admission_no_overlap_bounded_refresh(self):
        sample = AsyncMock(return_value=('sample', 'one'))
        with patch('leak_monitor.sample_dns', sample):
            self.gate.block('offline')
            await self.monitor.poll(self.gate)
            sample.assert_not_called()
            self.gate.healthy()
            await asyncio.gather(self.monitor.poll(self.gate), self.monitor.poll(self.gate))
            self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'sample')
            self.assertGreater(self.monitor.next_due - lm.time.monotonic(), 298)
            self.monitor.request()
            await self.monitor.poll(self.gate)
            sample.assert_awaited_once_with(self.port)
            self.monitor.last_start -= 31
            await self.monitor.poll(self.gate)
            self.assertEqual(sample.await_count, 2)

    async def test_drop_results_after_block_and_recovery_during_sample(self):
        async def replace_path(port):
            self.gate.block('path changed')
            self.gate.healthy()
            return 'sample', 'stale'
        with patch('leak_monitor.sample_dns', replace_path):
            await self.monitor.poll(self.gate)
        self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'pending')
        self.assertFalse(self.monitor.busy)

    async def test_inflight_request_cancelled_after_manual_block(self):
        started, stopped = asyncio.Event(), asyncio.Event()
        async def slow(port):
            started.set()
            try:
                await asyncio.sleep(20)
            finally:
                stopped.set()
        with patch('leak_monitor.sample_dns', slow):
            task = asyncio.create_task(self.monitor.poll(self.gate))
            await asyncio.wait_for(started.wait(), 1)
            self.gate.manual = True
            self.gate.block('manual')
            await asyncio.wait_for(task, 1)
        self.assertTrue(stopped.is_set())
        self.assertFalse(self.monitor.busy)
        self.assertIsNone(self.monitor.dns)

    async def test_timeout_warning_and_recovery_do_not_grant_or_revoke(self):
        with patch('leak_monitor.sample_dns', side_effect=[
                asyncio.TimeoutError, ('warning', 'CN'), ('sample', 'US')]) as sample:
            await self.monitor.poll(self.gate)
            self.assertTrue(self.monitor.retry)
            self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'unknown')
            self.assertTrue(self.gate.permitted())
            self.monitor.last_start -= 31
            self.monitor.next_due -= 31
            await self.monitor.poll(self.gate)
            self.assertFalse(self.monitor.retry)
            self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'warning')
            self.assertTrue(self.gate.permitted())
            self.monitor.last_start -= 301
            self.monitor.next_due -= 301
            await self.monitor.poll(self.gate)
            self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'sample')
            self.gate.manual = True
            self.monitor.request()
            await self.monitor.poll(self.gate)
            self.assertEqual(sample.await_count, 3)
            self.assertEqual(self.monitor.snapshot(self.gate)['state'], 'paused')

    async def test_audit_pause_or_stale_lease_suppresses_sampling(self):
        with patch('leak_monitor.sample_dns') as sample:
            self.gate.audit_pause = object()
            await self.monitor.poll(self.gate)
            self.gate.audit_pause = None
            self.gate.backend_current = lambda: False
            await self.monitor.poll(self.gate)
            self.gate.backend_current = None
            self.gate.last_success -= 50
            await self.monitor.poll(self.gate)
            sample.assert_not_called()

    async def test_cancel_reaps_sampler(self):
        script = "import time;time.sleep(30)"
        sleeper = await asyncio.create_subprocess_exec(sys.executable, '-c', script,
                                                      stdout=asyncio.subprocess.PIPE)
        try:
            with patch('leak_monitor.asyncio.create_subprocess_exec', return_value=sleeper):
                task = asyncio.create_task(self.monitor.poll(self.gate))
                await asyncio.sleep(.05)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertIsNotNone(sleeper.returncode)
                self.assertFalse(self.monitor.busy)
        finally:
            if sleeper.returncode is None:
                sleeper.kill()
                await sleeper.wait()

    def test_dns_distinguishes_inconclusive_from_warning(self):
        sample = dict(count=0, sources=0, countries=[], non_public=False, unknown=False)
        self.assertEqual(lm.dns_summary(sample)[0], 'unknown')
        sample.update(count=1, sources=1, countries=['US'])
        self.assertEqual(lm.dns_summary(sample)[0], 'partial')
        self.assertEqual(lm.dns_summary(dict(sample, sources=4))[0], 'sample')
        self.assertEqual(lm.dns_summary(dict(sample, unknown=True))[0], 'unknown')
        self.assertEqual(lm.dns_summary(dict(sample, countries=['CN', 'US']))[0], 'warning')
        self.assertEqual(lm.dns_summary(dict(sample, non_public=True))[0], 'warning')
        for v in [dict(countries=['US\ninjected']), dict(count=True), dict(sources=0)]:
            with self.assertRaises(ValueError):
                lm.dns_summary(dict(sample, **v))

    async def test_partial_diagnostics_retry_once_without_changing_admission(self):
        report = dict(count=1, sources=1, countries=['US'], unknown=False, non_public=False,
                      diagnostics={'dns-fastly': dict(kind='no_resolver', ms=1300),
                                   'dns-surfshark': dict(kind='sample', ms=2300),
                                   'dns-v4': dict(kind='timeout', ms=6000),
                                   'dns-v6': dict(kind='http_503', ms=900)})
        status, detail = lm.dns_summary(report)
        self.assertEqual(status, 'partial')
        for message in ('1/4', 'Fastly 无解析器数据', 'IPv4 超时', '6000 ms', 'IPv6 HTTP 503'):
            self.assertIn(message, detail)
        with patch('leak_monitor.sample_dns', return_value=(status, detail)):
            await self.monitor.poll(self.gate)
            self.assertTrue(self.monitor.retry)
            self.monitor.next_due -= 31
            self.monitor.last_start -= 31
            await self.monitor.poll(self.gate)
            self.assertFalse(self.monitor.retry)
            self.assertTrue(self.gate.permitted())
        self.assertEqual(lm.dns_summary(dict(report, countries=['CN']))[0], 'warning')
        for data in (dict(report, sources=3), dict(report, diagnostics={})):
            with self.assertRaises(ValueError):
                lm.dns_summary(data)
        for invalid in (dict(kind='http_200\nprivate'), dict(kind='sample', ms=-5), dict(kind='direct')):
            report['diagnostics']['dns-fastly'] = invalid
            with self.assertRaises(ValueError):
                lm.dns_summary(report)

    def test_track_address_changes_per_source_without_logging_ip(self):
        def observe(source, ip, ok=True):
            self.monitor.note_exit(dict(ok=ok, exit=dict(source=source, ip=ip)))
        observe('Mullvad', '1.1.1.1')
        observe('IPinfo', '8.8.8.8')
        observe('Mullvad', '8.8.8.8', False)
        self.assertIsNone(self.monitor.exit_change)
        with self.assertLogs('cfc.gateway') as logs:
            observe('Mullvad', '8.8.8.8')
        self.assertIsNotNone(self.monitor.exit_change)
        self.assertNotIn('8.8.8.8', str(logs.output))
        self.assertNotIn('1.1.1.1', json.dumps(self.monitor.snapshot(self.gate)))

    async def test_missing_or_old_peer_sample_never_reports_zero(self):
        native = Mock()
        native.peers.return_value = dict(processes=2, partial=1, gateway=0, other=1)
        await self.monitor.check_peers(native, 501, 60501, self.port)
        self.assertEqual(self.monitor.snapshot(self.gate)['peers']['other'], 1)
        self.monitor.peers = (lm.time.monotonic() - 20, *self.monitor.peers[1:])
        self.assertIsNone(self.monitor.snapshot(self.gate)['peers'])
        native.peers.side_effect = ValueError
        await self.monitor.check_peers(native, 501, 60501, self.port)
        self.assertIsNone(self.monitor.snapshot(self.gate)['peers'])


class ManualRestart(unittest.IsolatedAsyncioTestCase):
    async def test_manual_choice_survives_relaunch_until_explicit_resume(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as folder, patch('guard.SUPPORT', Path(folder)), \
             patch('guard.protected_instances', return_value={}), patch('guard.emit'), \
             patch.object(guard.Application, 'connect_local_code'):
            for expected in (False, True, False):
                app = guard.Application()
                try:
                    await app.setup()
                    self.assertEqual(app.gate.manual, expected)
                    self.assertFalse(app.gate.permitted())
                    app.set_manual(not expected)
                finally:
                    await app.gate.close()
                    app.check_server.close()
                    await app.check_server.wait_closed()
                    await app.close_panel()
                    app.lock.close()
                    if app.log_handler:
                        guard.logger.removeHandler(app.log_handler)
                        app.log_handler.close()
