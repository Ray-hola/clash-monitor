import asyncio
import pathlib
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
import vpn_check
import firewall
from guard import Gate, Application


class VPNPolicyTests(unittest.TestCase):
    def test_success_requires_matching_device_and_safe_exit(self):
        good = exit_report('safe')
        self.assertIs(vpn_check.validate_report(good, 'utun4'), good)
        for changes in (dict(device='utun5'), dict(device=None), dict(retryable=True),
                        dict(exit={}), dict(exit=dict(good['exit'], state='unsafe')),
                        dict(exit=dict(good['exit'], ok=False)), dict(exit=dict(good['exit'], ip='')),
                        dict(exit=dict(good['exit'], country=None))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                vpn_check.validate_report(dict(good, **changes), 'utun4')

    def test_retry_report_must_match_device_and_unconfirmed_exit(self):
        unknown = exit_report()
        self.assertIs(vpn_check.validate_report(unknown, 'utun4'), unknown)
        for changes in (dict(device='utun5'), dict(exit=dict(unknown['exit'], ok=True))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                vpn_check.validate_report(dict(unknown, **changes), 'utun4')

    def test_effective_app_environment_cannot_inherit_bypass_or_other_proxy(self):
        env = vpn_check.application_environment(dict(HTTP_PROXY='http://elsewhere:80', No_PrOxY='*',
                                                     NO_PROXY='*', SOME_SECRET='unrelated'), 55065)
        self.assertTrue(all(env[key] == 'http://127.0.0.1:55065' for key in vpn_check.PROXY_KEYS))
        self.assertEqual(env['NO_PROXY'], '')
        self.assertEqual(env['no_proxy'], '')
        self.assertEqual(env['SOME_SECRET'], 'unrelated')
        self.assertNotIn('No_PrOxY', env)

    def test_failed_fresh_preflight_never_spawns_application(self):
        account = SimpleNamespace(pw_uid=501)
        report = vpn_check.failure('DNS 失败')
        with patch('firewall.run_child', side_effect=firewall.VPNPreflightError(report)), patch('firewall.subprocess.Popen') as spawn:
            with self.assertRaises(firewall.VPNPreflightError):
                firewall.launch(account, 60501, 55065, 'claude')
            spawn.assert_not_called()


class VPNChecksTests(unittest.IsolatedAsyncioTestCase):
    async def test_scoped_gateway_requires_the_application_scope_result(self):
        import json

        for key, expected in [('scope', True), ('tun', False)]:
            result = exit_report('safe')
            result['device'] = 'app-only'
            result['checks'][0]['key'] = key
            process = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(json.dumps(result).encode(), b'')))
            with patch('vpn_check.asyncio.create_subprocess_exec', return_value=process) as spawn:
                report = await vpn_check.bounded_check('app-only', 55065)
                self.assertEqual(report['ok'], expected)
                self.assertEqual(spawn.call_args.args[-2:], ('--device', 'app-only'))

    async def test_backend_missing_and_malformed_reports_fail_closed(self):
        with patch('vpn_check.backend_path', return_value=pathlib.Path('/missing/cfc-checks')):
            self.assertFalse((await vpn_check.bounded_check('utun4', 55065))['ok'])
        class Process:
            returncode = 0
            async def communicate(self, payload):
                self.payload = payload
                return b'{"ok":true,"backend":"rust","checks":[]}', b''
        process = Process()
        with patch('vpn_check.asyncio.create_subprocess_exec', return_value=process):
            env = vpn_check.application_environment({'SOME_SECRET':'never-serialize'}, 55065)
            report = await vpn_check.bounded_check('utun4', 55065, env=env)
            self.assertFalse(report['ok'])
            self.assertNotIn(b'SOME_SECRET', process.payload)
            self.assertNotIn(b'never-serialize', process.payload)

    async def test_gate_requires_vpn_and_expires_or_disconnects_on_failure(self):
        gate = Gate(7893, require_tun=True, require_vpn=True)
        await gate.start()
        try:
            gate.update_tun(True, 'utun4', 'enabled')
            gate.healthy()
            self.assertFalse(gate.permitted())
            gate.update_vpn(dict(ok=True, reason='5/5'))
            gate.healthy()
            self.assertTrue(gate.permitted())
            gate.vpn_checked = time.monotonic() - vpn_check.LEASE - 1
            self.assertFalse(gate.permitted())
            gate.update_vpn(dict(ok=True, reason='5/5'))
            gate.healthy()
            gate.update_vpn(vpn_check.failure('DNS failed'))
            gate.healthy()
            self.assertFalse(gate.permitted())
        finally:
            await gate.close()

    async def test_no_vpn_pass_means_no_privileged_launch(self):
        app = Application()
        app.gate = Gate(7893, require_vpn=True)
        await app.gate.start()
        try:
            app.gate.healthy()
            with patch.object(app, 'privileged', new_callable=AsyncMock) as launch:
                with self.assertRaises(ValueError):
                    await app.launch('chrome')
                launch.assert_not_called()
        finally:
            await app.gate.close()


def exit_report(state='unavailable'):
    safe = state == 'safe'
    return dict(ok=safe, backend='rust', device='utun4', retryable=state == 'unavailable', reason='exit ' + state,
                checks=[dict(key=key, ok=safe if key == 'exit' else True, title=key, detail=state)
                        for key in ('tun', 'dns', 'api_route', 'exit', 'proxy')],
                exit=dict(state=state, ok=safe, ip='1.1.1.1' if safe else '', country='US' if safe else '',
                          diagnostics=[dict(source='fixture', kind='verified_response' if safe else 'timeout')]))


class ExitRecoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def echo(reader, writer):
            try:
                while True:
                    data = await reader.read(1024)
                    if not data: break
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
        self.upstream = await asyncio.start_server(echo, '127.0.0.1', 0)
        self.app = Application()
        self.app.gate = Gate(self.upstream.sockets[0].getsockname()[1], require_vpn=True)
        self.gate = self.app.gate
        self.gate.tun_device = 'utun4'
        self.port = await self.gate.start()
        self.gate.update_vpn(exit_report('safe'))
        self.gate.healthy()
        self.reader, self.writer = await asyncio.open_connection('127.0.0.1', self.port)
        self.writer.write(b'initial')
        await self.writer.drain()
        self.assertEqual(await asyncio.wait_for(self.reader.readexactly(7), 1), b'initial')

    async def asyncTearDown(self):
        self.writer.close()
        await self.writer.wait_closed()
        await self.gate.close()
        self.upstream.close()
        await self.upstream.wait_closed()
        await self.app.vpn_probe.close()

    async def test_unknown_keeps_existing_stream_without_renewing_successful_lease(self):
        checked = self.gate.vpn_checked
        generation = self.gate.generation
        for _ in range(3): self.gate.update_vpn(exit_report())
        self.assertEqual(self.gate.vpn_checked, checked)
        self.assertEqual(self.gate.generation, generation)
        self.assertTrue(self.gate.permitted())
        self.writer.write(b'alive'); await self.writer.drain()
        self.assertEqual(await asyncio.wait_for(self.reader.readexactly(5), 1), b'alive')
        self.gate.vpn_checked -= vpn_check.LEASE + 1
        self.assertFalse(self.gate.permitted())
        self.gate.update_vpn(exit_report())
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')

    async def test_unsafe_exit_closes_existing_stream_immediately(self):
        self.gate.update_vpn(exit_report('unsafe'))
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')

    async def test_repeated_unknown_while_offline_does_not_churn_workers(self):
        self.gate.exit_unavailable('first loss')
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')
        while self.gate.connections:
            await asyncio.sleep(.01)
        generation = self.gate.generation
        checked = self.gate.vpn_checked
        for _ in range(4):
            self.gate.update_vpn(exit_report())
            self.gate.exit_unavailable('retry exhausted')
            self.assertFalse(self.gate.permitted())
            self.assertEqual(self.gate.generation, generation)
            self.assertEqual(self.gate.vpn_checked, checked)
        self.gate.update_vpn(exit_report('unsafe'))
        self.assertGreater(self.gate.generation, generation)

    async def test_unknown_at_startup_never_opens_gate(self):
        gate = Gate(7893, require_vpn=True)
        gate.update_vpn(exit_report())
        gate.healthy()
        self.assertFalse(gate.permitted())

    async def test_retry_success_preserves_real_stream(self):
        import guard
        waiting, release = asyncio.Event(), asyncio.Event()
        count = 0
        checked = self.gate.vpn_checked
        async def probe(*args, **kwargs):
            nonlocal count
            count += 1
            if count == 1: return exit_report()
            waiting.set()
            await release.wait()
            return exit_report('safe')
        with patch('guard.entry_probe', return_value='route'), patch.object(self.app.vpn_probe, 'probe', side_effect=probe), patch('vpn_check.RETRY_INTERVAL', 0.01):
            task = asyncio.create_task(self.app.monitor_vpn())
            try:
                await asyncio.wait_for(waiting.wait(), 1)
                self.assertTrue(self.gate.permitted())
                self.assertEqual(self.gate.vpn_checked, checked)
                self.writer.write(b'retry'); await self.writer.drain()
                self.assertEqual(await asyncio.wait_for(self.reader.readexactly(5), 1), b'retry')
                release.set()
                for _ in range(100):
                    if self.gate.vpn_checked > checked: break
                    await asyncio.sleep(0.01)
                self.assertGreater(self.gate.vpn_checked, checked)
                self.assertTrue(self.gate.permitted())
            finally:
                task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_two_unknown_rounds_close_stream_without_extending_lease(self):
        with patch('guard.entry_probe', return_value='route'), patch.object(self.app.vpn_probe, 'probe', return_value=exit_report()), patch('vpn_check.RETRY_INTERVAL', 0.01):
            task = asyncio.create_task(self.app.monitor_vpn())
            try:
                self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')
                self.assertFalse(self.gate.vpn_current())
                self.assertIn('重试已用尽', self.gate.last_reason)
            finally:
                task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_only_exit_unavailable_can_be_retryable(self):
        report = exit_report()
        self.assertTrue(vpn_check.retryable(report))
        for key in ('tun', 'dns', 'api_route', 'proxy'):
            bad = exit_report(); next(item for item in bad['checks'] if item['key'] == key)['ok'] = False
            self.assertFalse(vpn_check.retryable(bad))
            with self.assertRaises(ValueError): vpn_check.validate_report(bad, 'utun4')
        report['exit']['state'] = 'unsafe'
        self.assertFalse(vpn_check.retryable(report))
        with self.assertRaises(ValueError): vpn_check.validate_report(report, 'utun4')

    async def test_unsafe_monitor_result_blocks_before_another_path_query(self):
        with patch('guard.entry_probe', return_value='route') as entry, patch.object(self.app.vpn_probe, 'probe', return_value=exit_report('unsafe')):
            task = asyncio.create_task(self.app.monitor_vpn())
            try:
                self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')
                self.assertFalse(self.gate.vpn_current())
                self.assertEqual(entry.call_count, 1)
            finally:
                task.cancel(); await asyncio.gather(task, return_exceptions=True)

    async def test_node_change_revokes_previous_exit_result_before_pool_probe(self):
        self.app.vpn_context = ('utun4', 'old-route', None)
        with patch('guard.entry_probe', return_value='new-route'), patch.object(self.app.health, 'probe') as health:
            self.assertIsNotNone(await self.app.probe_proxy(self.gate.generation))
            health.assert_not_called()
            self.assertFalse(self.gate.vpn_current())
            self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')

    async def test_safety_change_during_final_path_check_discards_old_success(self):
        checked = self.gate.vpn_checked
        finished = asyncio.Event()
        calls = 0
        async def entry():
            nonlocal calls
            calls += 1
            if calls == 2:
                self.gate.vpn_ok = False
                self.gate.block('isolation changed')
                finished.set()
            if calls > 2: await asyncio.Event().wait()
            return 'route'
        with patch('guard.entry_probe', side_effect=entry), patch.object(self.app.vpn_probe, 'probe', return_value=exit_report('safe')):
            task = asyncio.create_task(self.app.monitor_vpn())
            try:
                await asyncio.wait_for(finished.wait(), 1)
                await asyncio.sleep(0)
                self.assertFalse(self.gate.vpn_ok)
                self.assertEqual(self.gate.vpn_checked, checked)
            finally:
                task.cancel(); await asyncio.gather(task, return_exceptions=True)


class VPNPoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_conflicting_exit_cannot_reuse_success_in_either_rpc_mode(self):
        import json
        report = exit_report('safe')
        report['exit'] = dict(ok=False, state='unsafe', reason='fixture-private-detail')
        line = json.dumps(report).encode()
        script = 'import sys; sys.stdin.readline(); print(' + repr(line.decode()) + ',flush=True)'
        worker = vpn_check.VPNProbe((sys.executable, '-u', '-c', script))
        try:
            pooled = await worker.probe('utun4', 55065)
            self.assertIsNone(worker.process)
        finally:
            await worker.close()
        process = SimpleNamespace(returncode=0, communicate=AsyncMock(return_value=(line, b'')))
        with patch('vpn_check.asyncio.create_subprocess_exec', return_value=process):
            preflight = await vpn_check.bounded_check('utun4', 55065)
        for result in (pooled, preflight):
            self.assertFalse(result['ok'])
            self.assertFalse(vpn_check.retryable(result))
            self.assertIn('出口明细', result['reason'])
            self.assertNotIn('fixture-private-detail', result['reason'])

    async def test_native_rpc_process_is_reused_then_reaped_on_path_change(self):
        import json
        script = 'import sys,json; [print(' + repr(json.dumps(exit_report('safe'))) + ',flush=True) for line in sys.stdin]'
        worker = vpn_check.VPNProbe((sys.executable, '-u', '-c', script))
        try:
            self.assertTrue((await worker.probe('utun4', 55065, generation='first'))['ok'])
            first = worker.process
            self.assertTrue((await worker.probe('utun4', 55065, generation='first'))['ok'])
            self.assertIs(first, worker.process)
            self.assertTrue((await worker.probe('utun4', 55065, generation='second'))['ok'])
            self.assertIsNot(first, worker.process)
            self.assertIsNotNone(first.returncode)
        finally: await worker.close()

    async def test_protocol_failure_and_cancellation_reap_worker(self):
        for script in ["print('{}',flush=True)", "print('x'*270000,flush=True)"]:
            worker = vpn_check.VPNProbe((sys.executable, '-u', '-c', script))
            self.assertFalse((await worker.probe('utun4', 55065))['ok'])
            self.assertIsNone(worker.process)
        worker = vpn_check.VPNProbe((sys.executable, '-u', '-c', 'import time;time.sleep(60)'))
        task = asyncio.create_task(worker.probe('utun4', 55065))
        for _ in range(100):
            if worker.process is not None: break
            await asyncio.sleep(0.01)
        process = worker.process
        self.assertIsNotNone(process)
        task.cancel(); await asyncio.gather(task, return_exceptions=True)
        self.assertIsNone(worker.process)
        self.assertIsNotNone(process.returncode)
