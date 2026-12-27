import asyncio
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import firewall_watch
import guard
from native_status import DarwinStatus


@unittest.skipUnless(sys.platform == 'darwin', 'Darwin SDK only')
class StatusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(prefix='cm-status-')
        cls.addClassCleanup(folder.cleanup)
        lib = pathlib.Path(folder.name) / 'CMStatus.dylib'
        # The system python launcher injects its own SDKROOT, which may differ
        # from the SDK used by build.sh in a normal shell.
        env = os.environ.copy()
        env.pop('SDKROOT', None)
        env['SDKROOT'] = subprocess.check_output(
            ['/bin/bash', str(ROOT / 'scripts/macos-sdk.sh')], env=env, text=True).strip()
        env['MACOSX_DEPLOYMENT_TARGET'] = '13.0'
        subprocess.run(['/usr/bin/xcrun', 'clang', '-O3', '-Wall', '-Wextra', '-Werror', '-dynamiclib',
                        str(ROOT / 'Sources/status.c'), '-o', str(lib)], check=True, env=env)
        cls.status = DarwinStatus(lib)

    def test_exact_identity_executable_and_exit(self):
        with subprocess.Popen(['/bin/sleep', '10']) as child:
            try:
                uid, gid, path = os.getuid(), os.getgid(), b'/bin/sleep'
                self.assertTrue(self.status.alive(child.pid, uid, gid, path))
                self.assertFalse(self.status.alive(child.pid, uid + 1, gid, path))
                self.assertFalse(self.status.alive(child.pid, uid, gid + 1, path))
                self.assertFalse(self.status.alive(child.pid, uid, gid, b'/bin/not-sleep'))
            finally:
                child.terminate()
                child.wait()
            self.assertFalse(self.status.alive(child.pid, uid, gid, b'/bin/sleep'))

    def test_outside_claude_identity_needs_both_team_and_identifier(self):
        match = self.status.lib.cm_claude_identity
        self.assertTrue(match(b'Q6L2SF6YDW', b'com.anthropic.claude-code'))
        self.assertTrue(match(b'Q6L2SF6YDW', b'com.anthropic.claudefordesktop.helper'))
        self.assertFalse(match(b'FAKE', b'com.anthropic.claude-code'))
        self.assertFalse(match(b'Q6L2SF6YDW', b'other-app'))
        outside = self.status.outside_claude(os.getuid(), 60000 + os.getuid())
        self.assertNotIn(os.getpid(), outside)

    def test_snapshot_grows_and_reports_same_credentials_as_process(self):
        self.status.capacity = 8
        records = list(self.status.processes())
        self.assertGreater(len(records), 8)
        matches = [r for r in records if r[0] == os.getpid()]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0][1:6], (os.getppid(), os.geteuid(), os.getuid(), os.getegid(), os.getgid()))
        self.assertGreater(matches[0][6], 0)
        again = next(r for r in self.status.processes() if r[0] == os.getpid())
        self.assertEqual(matches[0][6], again[6])

    def test_peer_snapshot_scopes_identity_and_ignores_listeners(self):
        uid, gid = os.getuid(), os.getgid()
        row = next(r for r in self.status.processes() if r[0] == os.getpid())
        with patch.object(self.status, 'processes', return_value=[row]), socket.socket() as listener, \
             socket.socket() as client, socket.socket(type=socket.SOCK_DGRAM) as udp:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            listener.listen()
            self.assertEqual(self.status.peers(uid, gid + 1, port)['processes'], 0)
            initial = self.status.peers(uid, gid, port)
            self.assertEqual(initial['gateway'], 0)
            client.connect(listener.getsockname())
            with listener.accept()[0]:
                connected = self.status.peers(uid, gid, port)
                self.assertEqual(connected['gateway'], 1)
                self.assertEqual(connected['other'], initial['other'] + 1)
                udp.connect(listener.getsockname())
                self.assertEqual(self.status.peers(uid, gid, port)['other'], initial['other'] + 2)
            with patch.object(self.status, 'processes', return_value=[(*row[:-1], row[-1] + 1)]):
                self.assertEqual(self.status.peers(uid, gid, port)['partial'], 1)

    def test_native_audit_snapshot_preserves_records_and_rejects_non_ps(self):
        self.status.capacity = 8
        records, evidence = self.status.audit_processes(os.getuid(), os.getgid())
        row = next(r for r in records if r[0] == os.getpid())
        self.assertEqual(row[1:6], (os.getppid(), os.geteuid(), os.getuid(), os.getegid(), os.getgid()))
        self.assertNotIn(row, evidence)
        self.assertFalse(self.status.confirm_ps(row[0], row[6], row[1], row[2], row[4]))

    def test_snapshot_proof_is_bound_to_exact_process_and_keeps_full_tree_checks(self):
        tree = firewall_watch.ProcessTree(501, 60501)
        main = (7, 1, 501, 501, 60501, 60501, 1000)
        parent = (8, 7, 501, 501, 60501, 60501, 1001)
        ps = (9, 8, 0, 501, 60501, 60501, 1002)
        rows = [main, parent, ps]
        with patch('firewall_watch.native') as n:
            # Simulate a process that exits between sampling and Python's walk.
            n.confirm_ps.return_value = False
            n.audit_processes.return_value = (rows, {ps: 1})
            with self.assertRaises(firewall_watch.RecheckPS):
                tree.inspect()
            n.confirm_ps.assert_not_called()
            # A late lookup cannot undo failure of this exact sample.
            n.confirm_ps.return_value = True
            for status in (*firewall_watch.PS_FAILURES, 0, 2, None):
                with self.subTest(status=status), self.assertRaises(ValueError) as error:
                    tree.check_records(rows, {ps: status})
                self.assertNotIsInstance(error.exception, firewall_watch.RecheckPS)
            for other in ([main, parent, (*ps[:-1], 1003)],
                          [main, parent, (9, 7, *ps[2:])],
                          rows + [(10, 9, 501, 501, 60501, 60501, 1003)],
                          rows + [(10, 8, 0, 501, 60501, 60501, 1003)],
                          rows + [ps]):
                with self.subTest(other=other), self.assertRaises(ValueError) as error:
                    tree.check_records(other, {ps: 1})
                self.assertNotIsInstance(error.exception, firewall_watch.RecheckPS)
            n.confirm_ps.assert_not_called()
            n.audit_processes.return_value = (rows, {})
            with self.assertRaisesRegex(ValueError, '缺少当前快照'):
                tree.inspect()
            n.audit_processes.return_value = ([main], {})
            self.assertEqual(tree.inspect(), 1)

    def test_native_process_tree_and_orphaned_identity(self):
        tree = firewall_watch.ProcessTree(501, 60501)
        main = (6, 1, 501, 501, 60501, 60501, 1000000)
        child = (7, 6, 501, 501, 60501, 60501, 1000123)
        self.assertEqual(tree.check_records([child, main]), 2)
        with self.assertRaisesRegex(ValueError, 'pid=7'):
            tree.check_records([(7, 1, 501, 501, 20, 20, 1000123)])
        self.assertEqual(tree.check_records([(7, 1, 501, 501, 20, 20, 1000124)]), 0)

    def test_ps_recheck_requires_exact_ancestry_and_single_expected_change(self):
        tree = firewall_watch.ProcessTree(501, 60501)
        parent = (8, 1, 501, 501, 60501, 60501, 12345)
        child = (9, 8, 0, 501, 60501, 60501, 12346)
        with patch('firewall_watch.native') as n:
            n.confirm_ps.return_value = True
            with self.assertRaises(firewall_watch.RecheckPS):
                tree.check_records([parent, child])
            n.confirm_ps.assert_called_once_with(9, 12346, 8, 501, 60501)
            for rows in [[parent, child, (10, 9, 501, 501, 60501, 60501, 12347)],
                         [parent, child, (10, 8, 501, 501, 20, 20, 12347)],
                         [parent, (9, 8, 0, 501, 20, 60501, 12346)]]:
                with self.assertRaises(ValueError) as error:
                    tree.check_records(rows)
                self.assertNotIsInstance(error.exception, firewall_watch.RecheckPS)
            n.confirm_ps.return_value = False
            with self.assertRaises(ValueError) as error:
                tree.check_records([parent, child])
            self.assertNotIsInstance(error.exception, firewall_watch.RecheckPS)
        self.assertFalse(self.status.confirm_ps(os.getpid(), 1, os.getppid(), os.getuid(), os.getgid()))

    def test_interface_checks_exact_address_and_live_device(self):
        self.status.check_interface('lo0', {'inet4-address': ['127.0.0.1/8']})
        self.status.check_interface('lo0', {'inet6-address': ['::1/128']})
        for invalid in ('127.0.0.10', '127.0.0.1\0extra', 'not-an-ip'):
            with self.assertRaises(ValueError):
                self.status.check_interface('lo0', {'inet4-address': [invalid]})
        with self.assertRaises(ValueError):
            self.status.check_interface('utun999999', {'inet4-address': ['127.0.0.1/8']})

    def test_native_inspection_keeps_full_route_requirement(self):
        with patch('guard.native', self.status), patch('guard.UnixController') as controller, \
                patch('guard.clash_controller_path', return_value='test'), \
                patch('guard.managed_mihomo.selected', return_value=False), \
                patch('guard.tun_configuration', return_value=('lo0', {'inet4-address':['127.0.0.1']})), \
                patch('guard.subprocess.run') as run:
            response = controller.return_value.getresponse.return_value
            response.status, response.read.return_value = 200, b'{}'
            run.return_value.returncode, run.return_value.stdout = 0, 'interface: en0'
            with self.assertRaisesRegex(ValueError, '路由'):
                guard.inspect_tun()
            self.assertEqual(run.call_args.args[0], ['/sbin/route', '-n', 'get', '1.1.1.1'])


class TunRetryTests(unittest.IsolatedAsyncioTestCase):
    async def test_timeout_retries_once_within_existing_deadline(self):
        for error in (socket.timeout(), subprocess.TimeoutExpired(['/sbin/route'], .3)):
            with patch('guard.inspect_tun', side_effect=[error, 'utun4']) as probe:
                self.assertTrue((await guard.tun_probe())[0])
                self.assertEqual(probe.call_count, 2)
        with patch('guard.inspect_tun', side_effect=socket.timeout()) as probe:
            self.assertFalse((await guard.tun_probe())[0])
            self.assertEqual(probe.call_count, 2)

    async def test_explicit_failure_blocks_without_retry(self):
        with patch('guard.inspect_tun', side_effect=ValueError('设备不可用')) as probe:
            ok, _, reason = await guard.tun_probe()
            self.assertFalse(ok)
            self.assertIn('设备不可用', reason)
            probe.assert_called_once()

    async def test_timeout_then_explicit_failure_stays_blocked(self):
        with patch('guard.inspect_tun', side_effect=[socket.timeout(), ValueError('路由已改变')]):
            ok, _, reason = await guard.tun_probe()
            self.assertFalse(ok)
            self.assertIn('路由已改变', reason)

    async def test_outer_budget_cannot_be_renewed(self):
        calls = 0
        async def delayed(_):
            nonlocal calls
            calls += 1
            await asyncio.sleep(.65)
            if calls == 1:
                raise socket.timeout()
            return 'utun4'
        with patch('guard.asyncio.to_thread', side_effect=delayed):
            self.assertFalse((await guard.tun_probe())[0])
            self.assertEqual(calls, 2)
