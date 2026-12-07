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
            result = dict(ok=True, backend='rust', checks=[dict(ok=True, key=entry) for entry in
                         (key, 'dns', 'api_route', 'exit', 'proxy')])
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
