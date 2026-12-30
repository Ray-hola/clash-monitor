import asyncio
import pathlib
import sys
import subprocess
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
import firewall_watch as audit
from guard import Application, Gate, ProxyFailure
from vpn_check import ExitBackoff


class AuditTests(unittest.TestCase):
    def test_lost_identity_reparenting_pid_reuse_and_unrelated_browser(self):
        tree = audit.ProcessTree(501, 60501)
        main = '201 1 501 501 60501 60501 S Mon Oct 5 11:00:00 2026\n'
        plain = '300 1 501 501 20 20 S Mon Oct 5 11:00:00 2026\n'
        child = '202 201 501 501 60501 60501 S Mon Oct 5 11:00:01 2026\n'
        bad = '203 202 501 501 20 20 S Mon Oct 5 11:00:03 2026\n'
        self.assertEqual(tree.check(plain + main + child), 2)
        with self.assertRaisesRegex(ValueError, 'pid=203'):
            tree.check(bad + child + main + plain)
        with self.assertRaisesRegex(ValueError, 'pid=203'):
            tree.check(plain + bad.replace('203 202', '203 1'))
        self.assertEqual(tree.check(plain + bad.replace('11:00:03', '12:00:10')), 0)
        for changed in ('501 501 20 60501', '501 0 60501 60501', '501 501 60501 20'):
            with self.assertRaisesRegex(ValueError, 'pid=201'):
                tree.check(main.replace('501 501 60501 60501', changed))
        with self.assertRaises(ValueError):
            tree.check('')

    def test_sample_clock_is_shared_with_a_new_interpreter(self):
        before = audit.now()
        child = subprocess.check_output([sys.executable, '-I', '-c',
                'import sys;sys.path.insert(0,sys.argv[1]);import firewall_watch;print(firewall_watch.now())',
                str(pathlib.Path(audit.__file__).parent)], text=True)
        self.assertLessEqual(before, float(child))
        self.assertTrue(audit.valid(dict(checked=float(child), ok=True), audit.now()))

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin kqueue')
    def test_real_exit_wait_does_not_return_immediately_for_a_running_process(self):
        with subprocess.Popen(['/bin/sleep', '0.25']) as process:
            started = audit.now()
            audit.wait_for_exit(process.pid, started)
            self.assertGreaterEqual(audit.now() - started, audit.EXIT_WAIT_LIMIT * 0.8)

    @unittest.skipUnless(sys.platform == 'darwin', 'Darwin kqueue')
    def test_exit_notification_is_bounded_by_first_sample_and_error_is_immediate(self):
        with patch('firewall_watch.now', return_value=100.05), patch('firewall_watch.select.kqueue') as q:
            audit.wait_for_exit(13, 100)
            q.return_value.close.assert_called_once()
            args = q.return_value.control.call_args.args
            self.assertEqual(args[0][0].ident, 13)
            self.assertAlmostEqual(args[2], .07)
            q.reset_mock()
            audit.wait_for_exit(13, 99.9)
            q.assert_not_called()
            q.side_effect = ProcessLookupError()
            audit.wait_for_exit(13, 100)
            q.assert_called_once()

    def test_full_audit_always_runs_after_exit_and_never_waits_twice(self):
        import json
        from unittest.mock import Mock
        wire = Mock()
        for second, allowed in [(15, True), (audit.RecheckPS('still present', 13), False),
                                (ValueError('unexpected identity'), False)]:
            wire.reset_mock()
            with patch('firewall_watch.ProcessTree.inspect',
                       side_effect=[audit.RecheckPS('verified', 13), second]), \
                 patch('firewall_watch.verify') as verify, \
                 patch('firewall_watch.wait_for_exit') as wait, \
                 patch('firewall_watch.time.sleep', side_effect=InterruptedError), \
                 self.assertRaises(InterruptedError):
                audit.serve(wire, 501, [])
            samples = [json.loads(call.args[0]) for call in wire.sendall.call_args_list]
            self.assertEqual(len(samples), 2)
            self.assertEqual(verify.call_count, 2)
            self.assertFalse(samples[0]['ok'])
            self.assertTrue(samples[0]['recheck_ps'])
            wait.assert_called_once_with(13, samples[0]['checked'])
            self.assertEqual(samples[1]['ok'], allowed)
            self.assertFalse(samples[1].get('recheck_ps'))

    def test_ps_still_present_after_uid_change_cannot_resume(self):
        import json
        from unittest.mock import Mock
        wire = Mock()
        parent = (12, 1, 501, 501, 60501, 60501, 10)
        child = (13, 12, 0, 501, 60501, 60501, 11)
        restored = (13, 12, 501, 501, 60501, 60501, 11)
        with patch('firewall_watch.native') as native, patch('firewall_watch.verify') as verify, \
             patch('firewall_watch.wait_for_exit'), patch('firewall_watch.santa_policy.Auditor'), \
             patch('firewall_watch.time.sleep', side_effect=InterruptedError):
            native.audit_processes.side_effect = [([parent, child], {child: 1}), ([parent, restored], {})]
            audit.santa_policy.Auditor.return_value.sample.return_value = None
            with self.assertRaises(InterruptedError):
                audit.serve(wire, 501, [])
        first, second = [json.loads(call.args[0]) for call in wire.sendall.call_args_list]
        self.assertEqual(verify.call_count, 2)
        self.assertTrue(first['recheck_ps'])
        self.assertFalse(second['ok'])
        self.assertFalse(second.get('recheck_ps'))
        self.assertIn('原进程仍在', second['reason'])

    def test_pf_status_parent_and_local_policy_all_required(self):
        from types import SimpleNamespace
        base = ['Status: Enabled', 'anchor "com.apple/*" all', 'expected']
        def snapshot(values):
            return patch('firewall_watch.subprocess.run',
                         side_effect=[SimpleNamespace(stdout=v, returncode=0) for v in values])
        with snapshot(base):
            expected = audit.signature('test')
        for index, replacement in [(0, 'Status: Disabled'), (1, 'missing'),
                                   (1, base[1] + '\npass all'), (1, base[1] + '\nanchor "other"'),
                                   (2, ''), (2, 'unexpected')]:
            values = base.copy()
            values[index] = replacement
            with snapshot(values), self.assertRaises(ValueError):
                audit.verify('test', expected)
        with snapshot(base):
            audit.verify('test', expected)

    def test_pf_retries_once_only_for_timed_out_reads(self):
        import json
        from unittest.mock import Mock
        for first, retries in [(audit.PFReadTimeout('read'), True),
                               (ValueError('PF disabled'), False),
                               (subprocess.TimeoutExpired(['ps'], 1), False)]:
            wire = Mock()
            with patch.object(audit, 'verify', side_effect=[first, first]), \
                 patch.object(audit, 'time') as clock, patch.object(audit.santa_policy, 'Auditor') as santa, \
                 self.assertRaises(InterruptedError):
                santa.return_value.sample.return_value = None
                clock.clock_gettime.return_value = 100
                clock.sleep.side_effect = InterruptedError
                audit.serve(wire, 501, ['a', 'b'])
            samples = [json.loads(c.args[0]) for c in wire.sendall.call_args_list]
            self.assertEqual(len(samples), 1 + int(retries))
            self.assertFalse(samples[-1].get('recheck_pf'))
            self.assertFalse(samples[-1]['ok'])

    def test_explicit_pf_failure_beats_concurrent_timeout(self):
        def query(args, expected):
            if args[0] == '-s':
                raise audit.PFReadTimeout('read')
            if args[0] == '-a':
                raise ValueError('anchor changed')
        with audit.ThreadPoolExecutor(3) as pool, patch.object(audit, '_read_pf', side_effect=query):
            with self.assertRaisesRegex(ValueError, 'anchor changed'):
                audit.verify('test', ['a', 'b'], pool)

    def test_cooldowns_are_independent_bounded_and_never_reset_by_skips(self):
        schedule = ExitBackoff()
        def record(name='IPinfo', kind='http_status', seconds=None):
            schedule.observe({'exit': {'diagnostics': [dict(source=name, kind=kind, http=429,
                                                               retry_after=seconds)]}})
        with patch('vpn_check.time.monotonic', return_value=1000) as now:
            record()
            self.assertEqual(schedule.schedule(), {'IPinfo': 60})
            record(kind='rate_limited_skip')
            now.return_value += 60
            self.assertFalse(schedule.schedule())
            record()
            record('Mullvad', seconds=240)
            self.assertEqual(schedule.schedule(), {'IPinfo': 120, 'Mullvad': 240})
            record(seconds=10000)
            self.assertEqual(schedule.schedule()['IPinfo'], 900)
            record(kind='verified_response')
            self.assertEqual(schedule.schedule(), {'Mullvad': 240})
            record()
            self.assertEqual(schedule.schedule()['IPinfo'], 60)


class StreamAuditTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.echo_writers = []
        async def echo(reader, writer):
            self.echo_writers.append(writer)
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
        self.server = await asyncio.start_server(echo, '127.0.0.1', 0)
        self.app = Application()
        self.gate = self.app.gate = Gate(self.server.sockets[0].getsockname()[1], require_vpn=True)
        self.gate.backend_current = self.app.backend_current
        self.port = await self.gate.start()
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.gate.update_vpn(dict(ok=True))
        self.gate.healthy()
        self.stream = await asyncio.open_connection('127.0.0.1', self.port)
        # Complete the protected handshake before opening the independent control.
        await self.roundtrip(self.stream)
        self.other = await asyncio.open_connection('127.0.0.1', self.gate.upstream_port)

    async def roundtrip(self, pair):
        reader, writer = pair
        writer.write(b'ping')
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(4), 1), b'ping')

    async def asyncTearDown(self):
        self.stream[1].close()
        self.other[1].close()
        await self.gate.close()
        self.server.close()
        await self.server.wait_closed()
        for writer in [self.stream[1], self.other[1], *self.echo_writers]:
            writer.close()
            await writer.wait_closed()

    async def test_root_peer_required(self):
        import socket
        with audit.Receiver() as receiver, socket.socket(socket.AF_UNIX) as client:
            client.connect(str(receiver.path))
            with patch('firewall_watch.peer_uid', return_value=501), self.assertRaises(ValueError):
                await receiver.connect()
        self.assertFalse(receiver.path.exists())

    async def test_watch_failure_closes_only_gateway_and_requires_fresh_checks(self):
        app = self.app
        app.vpn_wake = asyncio.Event()
        generation = self.gate.generation
        app.audit_sample(dict(ok=False, reason='PF 专用锚点异常', checked=audit.now()))
        self.assertTrue(app.vpn_wake.is_set())
        self.assertFalse(app.probe_current(generation))
        self.assertFalse(self.gate.vpn_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)
        app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertFalse(self.gate.permitted())
        self.assertEqual(app.good, 0)
        app.set_manual(True)
        app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.gate.update_vpn(dict(ok=True))
        self.gate.healthy()
        self.assertFalse(self.gate.permitted())

    async def test_lost_watcher_blocks_existing_stream_without_polling_ui(self):
        reader = asyncio.StreamReader()
        reader.feed_eof()
        from unittest.mock import Mock
        await self.app.watch_audit(reader, Mock())
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)

    async def test_earlier_ok_cannot_override_newer_audit_failure(self):
        earlier = audit.now()
        self.app.audit_sample(dict(ok=False, checked=earlier, reason="PF failure"))
        self.app.audit_sample(dict(ok=True, count=1, checked=earlier))
        self.assertFalse(self.app.audit_current())
        self.assertFalse(self.gate.permitted())
        await self.roundtrip(self.other)

    async def test_pf_timeout_freezes_both_directions_and_restores_same_stream(self):
        g = self.gate
        generation, stamp = g.generation, self.app.audit_stamp
        self.app.audit_sample(dict(ok=False, recheck_pf=True, reason='PF', checked=audit.now()))
        self.assertFalse(g.permitted())
        self.assertEqual(stamp, self.app.audit_stamp)
        sent = g.upload, g.download
        self.stream[1].write(b'upload')
        self.echo_writers[0].write(b'download')
        await self.roundtrip(self.other)
        self.assertEqual(sent, (g.upload, g.download))
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertEqual(generation, g.generation)
        self.assertEqual(await asyncio.wait_for(self.stream[0].readexactly(14), 1), b'downloadupload')

    async def test_pf_retry_is_clipped_to_original_lease_and_cannot_replay(self):
        self.app.audit_stamp = audit.now() - audit.LEASE + .20
        sample = dict(ok=False, recheck_pf=True, reason='PF', checked=audit.now())
        self.app.audit_sample(sample)
        self.assertLessEqual(self.gate.audit_pause.deadline, self.app.audit_stamp + audit.LEASE)
        self.app.audit_sample(dict(ok=True, checked=sample['checked'], count=2))
        self.assertFalse(self.gate.ready)
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')

    async def test_pending_pf_and_controller_reads_must_both_pass(self):
        import guard
        with self.gate.read_scope('TUN'):
            guard._retry_notice.get()()
            self.app.audit_sample(dict(ok=False, recheck_pf=True, reason='PF', checked=audit.now()))
            self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
            self.assertFalse(self.gate.permitted())
            await self.roundtrip(self.other)
        await self.roundtrip(self.stream)

    async def test_explicit_failure_wins_during_pf_retry(self):
        self.app.audit_sample(dict(ok=False, recheck_pf=True, reason='PF', checked=audit.now()))
        self.app.audit_sample(dict(ok=False, reason='rules changed', checked=audit.now()))
        self.assertFalse(self.gate.ready)
        self.assertFalse(self.app.audit_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)

    def pause(self):
        self.app.audit_sample(dict(ok=False, reason='ps', recheck_ps=True, checked=audit.now()))
        self.assertFalse(self.gate.permitted())
        self.assertIsNotNone(self.gate.audit_pause)

    async def test_verified_ps_pauses_both_directions_until_clean_sample(self):
        old = self.gate.generation
        original = self.app.audit_stamp
        self.pause()
        self.assertEqual(self.app.audit_stamp, original)
        sent, received = self.gate.upload, self.gate.download
        self.echo_writers[0].write(b'remote')
        await self.echo_writers[0].drain()
        self.stream[1].write(b'suspended')
        await self.stream[1].drain()
        extra = await asyncio.open_connection('127.0.0.1', self.port)
        extra[1].write(b'new')
        await extra[1].drain()
        await self.roundtrip(self.other)
        await asyncio.sleep(.03)
        self.assertEqual(self.gate.upload, sent)
        self.assertEqual(self.gate.download, received)
        self.assertEqual(len(self.gate.pending), 1)
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertEqual(self.gate.generation, old)
        self.assertTrue(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.stream[0].readexactly(15), 1), b'remotesuspended')
        self.assertEqual(await asyncio.wait_for(extra[0].readexactly(3), 1), b'new')
        extra[1].close()
        await extra[1].wait_closed()

    async def test_expired_initial_ps_never_starts_another_budget(self):
        self.app.audit_stamp = audit.now() - 1
        self.app.audit_sample(dict(ok=False, reason='ps', recheck_ps=True,
                                   checked=audit.now() - audit.RECHECK_LIMIT - .001))
        self.assertIn('首轮采样已超过复核时限', self.gate.last_reason)
        self.assertFalse(self.gate.permitted())
        self.assertIsNone(self.gate.audit_pause)
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)

    async def test_ps_recheck_stall_is_bounded_and_drops_queued_data(self):
        self.pause()
        uploaded = self.gate.upload
        self.stream[1].write(b'blocked')
        await self.stream[1].drain()
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), .7), b'')
        self.assertEqual(self.gate.upload, uploaded)
        self.assertFalse(self.app.audit_current())
        self.assertFalse(self.gate.vpn_current())
        await self.roundtrip(self.other)

    async def test_ps_recheck_rejects_replayed_heartbeat(self):
        self.pause()
        stamp = self.gate.audit_pause.checked
        self.app.audit_sample(dict(ok=True, count=2, checked=stamp))
        self.assertFalse(self.gate.permitted())
        self.assertFalse(self.app.audit_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), .5), b'')

    async def test_ps_recheck_does_not_extend_expired_health(self):
        self.pause()
        self.gate.last_success -= 60
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertFalse(self.gate.permitted())
        self.assertFalse(self.app.audit_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), .5), b'')

    async def test_ps_recheck_cannot_repeat(self):
        self.pause()
        self.app.audit_sample(dict(ok=False, reason='ps', recheck_ps=True, checked=audit.now()))
        self.assertIsNone(self.gate.audit_pause)
        self.assertFalse(self.gate.vpn_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), .5), b'')

    async def test_hard_block_during_recheck_always_wins(self):
        self.pause()
        self.app.set_manual(True)
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertIsNone(self.gate.audit_pause)
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), .5), b'')

    async def test_stale_lease_never_reopens_on_delayed_sample(self):
        self.app.audit_stamp -= audit.LEASE + 1
        self.assertFalse(self.gate.permitted())
        self.app.audit_sample(dict(ok=True, count=2, checked=audit.now()))
        self.assertFalse(self.gate.vpn_current())
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)

    async def test_path_switch_during_successful_retry_invalidates_result_and_wakes_vpn(self):
        app = self.app
        app.vpn_context = ('', 'old', None)
        app.vpn_wake = asyncio.Event()
        with patch('guard.entry_probe', side_effect=['old', 'old', 'changed']), patch.object(
                app.health, 'probe', side_effect=[ProxyFailure('TLS', 'timeout', True), None]):
            self.assertIsNotNone(await app.probe_cycle(self.gate.generation, 15))
        self.assertTrue(app.vpn_wake.is_set())
        self.assertFalse(self.gate.vpn_current())
        self.assertEqual(await asyncio.wait_for(self.stream[0].read(1), 1), b'')
        await self.roundtrip(self.other)
