import asyncio
import ctypes
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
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

    def test_owns_listener_loopback_ipv4_and_v4mapped_ipv6(self):
        pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
        raw = self.status.lib.cm_owns_listener
        check = self.status.check_listener
        birth = self.status.process_birth(pid, uid, gid)
        self.assertIsNotNone(birth)
        self.assertGreater(birth, 0)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            # Bound but not listening (TSI_S_CLOSED) must not match.
            self.assertIs(self.status.owns_listener(pid, uid, gid, port), False)
            self.assertEqual(raw(pid, uid, gid, port), 0)
            self.assertEqual(check(pid, birth, uid, gid, None, port), 0)

            listener.listen(4)
            self.assertIs(self.status.owns_listener(pid, uid, gid, port), True)
            self.assertEqual(raw(pid, uid, gid, port), 1)
            self.assertEqual(check(pid, birth, uid, gid, None, port), 1)

            # Wrong port returns False / 0.
            other_port = port - 1 if port > 1 else port + 1
            self.assertIs(self.status.owns_listener(pid, uid, gid, other_port), False)
            self.assertEqual(raw(pid, uid, gid, other_port), 0)
            self.assertEqual(check(pid, birth, uid, gid, None, other_port), 0)

            # Wrong uid/gid (including macOS unsigned nobody) returns strict 0 from cm_owns_listener
            # and CM_LISTEN_CRED_MISMATCH (-4) from cm_check_listener.
            for bad_uid, bad_gid in ((uid + 1, gid), (uid, gid + 1), (4294967294, 4294967294)):
                self.assertIs(self.status.owns_listener(pid, bad_uid, bad_gid, port), False)
                self.assertEqual(raw(pid, bad_uid, bad_gid, port), 0)
                self.assertEqual(check(pid, birth, bad_uid, bad_gid, None, port), -4)

            # Birth mismatch returns CM_LISTEN_BIRTH_MISMATCH (-5); wrong path returns -6.
            self.assertEqual(check(pid, birth + 1, uid, gid, None, port), -5)
            self.assertEqual(check(pid, birth, uid, gid, '/bin/not-this-process', port), -6)
            self.assertEqual(check(pid, birth, uid, gid, '', port), -1)

            # Out-of-range / wraparound / invalid args fail closed without ctypes wraparound.
            for bad in ((0, uid, gid, port), (-1, uid, gid, port),
                        (0x80000000, uid, gid, port), (0x100000000 + pid, uid, gid, port),
                        (pid, uid, gid, 0), (pid, uid, gid, -1),
                        (pid, uid, gid, 65536 + port),
                        (pid, -1, gid, port), (pid, uid, -1, port),
                        (pid, 0xffffffff, gid, port), (pid, uid, 0xffffffff, port),
                        (pid, 0x100000000 + uid, gid, port), (pid, uid, 0x100000000 + gid, port),
                        (True, uid, gid, port), (pid, uid, gid, str(port))):
                with self.subTest(bad=bad):
                    self.assertIs(self.status.owns_listener(*bad), False)
            # Raw cm_owns_listener strictly returns 0 (never truthy -1) on invalid args.
            for raw_bad in ((0, uid, gid, port), (-1, uid, gid, port),
                            (pid, uid, gid, 0), (pid, 0xffffffff, gid, port),
                            (pid, uid, 0xffffffff, port)):
                self.assertEqual(raw(*raw_bad), 0)
            self.assertEqual(self.status.lib.cm_check_listener(0, 0, uid, gid, None, port, 0), -1)
            self.assertEqual(self.status.lib.cm_check_listener(-1, 0, uid, gid, None, port, 0), -1)
            self.assertEqual(self.status.lib.cm_check_listener(pid, 0, uid, gid, None, 0, 0), -1)
            self.assertEqual(self.status.lib.cm_check_listener(pid, 0, 0xffffffff, gid, None, port, 0), -1)
            self.assertEqual(self.status.lib.cm_check_listener(pid, 0, uid, 0xffffffff, None, port, 0), -1)

            # Strict mode rejects extra INET TCP listeners with CM_LISTEN_UNEXPECTED_BIND (-10).
            self.assertEqual(check(pid, birth, uid, gid, None, port, strict_no_extra=True), 1)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as extra:
                extra.bind(('127.0.0.1', 0))
                extra.listen(1)
                self.assertEqual(check(pid, birth, uid, gid, None, port, strict_no_extra=True), -10)
                self.assertEqual(check(pid, birth, uid, gid, None, port, strict_no_extra=False), 1)

            # Open >64 extra FDs to exercise PROC_PIDLISTFDS slack / sizing loop.
            pipes = []
            try:
                for _ in range(70):
                    pipes.append(os.pipe())
                self.assertIs(self.status.owns_listener(pid, uid, gid, port), True)
                self.assertEqual(check(pid, birth, uid, gid, None, port), 1)
            finally:
                for rfd, wfd in pipes:
                    os.close(rfd)
                    os.close(wfd)

        # Closed listener socket must return False / 0.
        self.assertIs(self.status.owns_listener(pid, uid, gid, port), False)
        self.assertEqual(raw(pid, uid, gid, port), 0)

        # Dual-stack AF_INET6 v4-mapped ::ffff:127.0.0.1 listener must return True / 1.
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener6:
            listener6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            listener6.bind(('::ffff:127.0.0.1', 0))
            port6 = listener6.getsockname()[1]
            listener6.listen(4)
            self.assertIs(self.status.owns_listener(pid, uid, gid, port6), True)
            self.assertEqual(raw(pid, uid, gid, port6), 1)
            self.assertEqual(check(pid, birth, uid, gid, None, port6), 1)

    def test_owns_listener_rejects_established_non_loopback_udp_unix_and_reuseport(self):
        pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
        raw = self.status.lib.cm_owns_listener
        check = self.status.check_listener

        # Established non-listening socket on exact 127.0.0.1:port after closing listener.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', port))
                accepted, _ = listener.accept()
                with accepted:
                    # Listener still open with active established connections -> True / 1.
                    self.assertIs(self.status.owns_listener(pid, uid, gid, port), True)
                    self.assertEqual(raw(pid, uid, gid, port), 1)
                    # Client's local port is ESTABLISHED, not LISTEN -> False / 0.
                    client_port = client.getsockname()[1]
                    self.assertIs(self.status.owns_listener(pid, uid, gid, client_port), False)
                    self.assertEqual(raw(pid, uid, gid, client_port), 0)
                    # Close listener while accepted remains ESTABLISHED on 127.0.0.1:port -> False / 0.
                    listener.close()
                    self.assertIs(self.status.owns_listener(pid, uid, gid, port), False)
                    self.assertEqual(raw(pid, uid, gid, port), 0)
        finally:
            listener.close()

        # Wildcard IPv4 0.0.0.0 listener must return False / 0.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as wildcard4:
            wildcard4.bind(('0.0.0.0', 0))
            wport4 = wildcard4.getsockname()[1]
            wildcard4.listen(4)
            self.assertIs(self.status.owns_listener(pid, uid, gid, wport4), False)
            self.assertEqual(raw(pid, uid, gid, wport4), 0)

        # Wildcard IPv6 [::] and pure IPv6 loopback [::1] (both V6ONLY=0 and 1) must return False / 0.
        for addr in ('::', '::1'):
            for v6only in (0, 1):
                with self.subTest(addr=addr, v6only=v6only), \
                        socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock6:
                    sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
                    sock6.bind((addr, 0))
                    p6 = sock6.getsockname()[1]
                    sock6.listen(4)
                    self.assertIs(self.status.owns_listener(pid, uid, gid, p6), False)
                    self.assertEqual(raw(pid, uid, gid, p6), 0)

        # UDP socket bound to 127.0.0.1:port must return False / 0.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(('127.0.0.1', 0))
            uport = udp.getsockname()[1]
            self.assertIs(self.status.owns_listener(pid, uid, gid, uport), False)
            self.assertEqual(raw(pid, uid, gid, uport), 0)

        # AF_UNIX listening socket must not match.
        with tempfile.TemporaryDirectory(prefix='cm-unix-') as tmp, \
                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as unix_sock:
            unix_sock.bind(os.path.join(tmp, 's.sock'))
            unix_sock.listen(1)
            self.assertIs(self.status.owns_listener(pid, uid, gid, port), False)
            self.assertEqual(raw(pid, uid, gid, port), 0)

        # SO_REUSEPORT listener on 127.0.0.1:port must fail closed (0 from cm_owns_listener, -9 from cm_check_listener).
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as shared:
            shared.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            shared.bind(('127.0.0.1', 0))
            sport = shared.getsockname()[1]
            shared.listen(4)
            self.assertIs(self.status.owns_listener(pid, uid, gid, sport), False)
            self.assertEqual(raw(pid, uid, gid, sport), 0)
            self.assertEqual(check(pid, 0, uid, gid, None, sport), -9)

        # SO_REUSEPORT on dual-stack ::ffff:127.0.0.1 must also fail closed (-9).
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as shared6:
            shared6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            shared6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            shared6.bind(('::ffff:127.0.0.1', 0))
            sport6 = shared6.getsockname()[1]
            shared6.listen(4)
            self.assertIs(self.status.owns_listener(pid, uid, gid, sport6), False)
            self.assertEqual(raw(pid, uid, gid, sport6), 0)
            self.assertEqual(check(pid, 0, uid, gid, None, sport6), -9)

    def test_owns_listener_process_lifecycle_and_other_pid(self):
        uid, gid = os.getuid(), os.getgid()
        raw = self.status.lib.cm_owns_listener
        check = self.status.check_listener
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
            listener.listen(1)

            # Another live process does not own our listener -> False / 0.
            child = subprocess.Popen(['/bin/sleep', '10'])
            try:
                child_birth = self.status.process_birth(child.pid, uid, gid, '/bin/sleep')
                self.assertIsNotNone(child_birth)
                self.assertIs(self.status.owns_listener(child.pid, uid, gid, port), False)
                self.assertEqual(raw(child.pid, uid, gid, port), 0)
                self.assertEqual(check(child.pid, child_birth, uid, gid, '/bin/sleep', port), 0)

                # Suspended (SSTOP) child fails closed (-3 from check, 0 from owns); resumed returns 0.
                os.kill(child.pid, signal.SIGSTOP)
                deadline = time.monotonic() + 2.0
                while check(child.pid, child_birth, uid, gid, '/bin/sleep', port) != -3 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(check(child.pid, child_birth, uid, gid, '/bin/sleep', port), -3)
                self.assertEqual(raw(child.pid, uid, gid, port), 0)
                self.assertIs(self.status.owns_listener(child.pid, uid, gid, port), False)

                os.kill(child.pid, signal.SIGCONT)
                deadline = time.monotonic() + 2.0
                while check(child.pid, child_birth, uid, gid, '/bin/sleep', port) != 0 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(check(child.pid, child_birth, uid, gid, '/bin/sleep', port), 0)
                self.assertEqual(raw(child.pid, uid, gid, port), 0)
            finally:
                try:
                    os.kill(child.pid, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                child.kill()
                child.wait()

            # Reaped dead process -> False / 0 from owns, -2 (CM_LISTEN_NO_PROC) from check.
            self.assertIs(self.status.owns_listener(child.pid, uid, gid, port), False)
            self.assertEqual(raw(child.pid, uid, gid, port), 0)
            self.assertEqual(check(child.pid, child_birth, uid, gid, '/bin/sleep', port), -2)

            # Unreaped exited child (SZOMB) -> False / 0 from owns, -2/-3 (no proc / not alive) from check.
            zombie = subprocess.Popen(['/usr/bin/true'])
            try:
                deadline = time.monotonic() + 2.0
                while check(zombie.pid, 0, uid, gid, None, port) not in (-2, -3) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIn(check(zombie.pid, 0, uid, gid, None, port), (-2, -3))
                self.assertEqual(raw(zombie.pid, uid, gid, port), 0)
                self.assertIs(self.status.owns_listener(zombie.pid, uid, gid, port), False)
            finally:
                zombie.wait()

        # Cross-PID live child owning a loopback TCP listener (and SIGSTOP/SIGCONT on it).
        helper_code = (
            'import socket, sys; '
            's = socket.socket(socket.AF_INET, socket.SOCK_STREAM); '
            's.bind(("127.0.0.1", 0)); '
            's.listen(4); '
            'print(s.getsockname()[1], flush=True); '
            'sys.stdin.read()'
        )
        child = subprocess.Popen(
            [sys.executable, '-c', helper_code],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        try:
            child_port = int(child.stdout.readline().strip())
            child_birth = self.status.process_birth(child.pid, uid, gid)
            self.assertIsNotNone(child_birth)
            self.assertIs(self.status.owns_listener(child.pid, uid, gid, child_port), True)
            self.assertEqual(raw(child.pid, uid, gid, child_port), 1)
            self.assertEqual(check(child.pid, child_birth, uid, gid, None, child_port, strict_no_extra=True), 1)
            self.assertEqual(check(child.pid, child_birth + 1, uid, gid, None, child_port), -5)
            # Parent process does not own the child's listener.
            self.assertIs(self.status.owns_listener(os.getpid(), uid, gid, child_port), False)
            self.assertEqual(raw(os.getpid(), uid, gid, child_port), 0)
            # Suspending the listening child fails closed; resuming restores ownership.
            os.kill(child.pid, signal.SIGSTOP)
            deadline = time.monotonic() + 2.0
            while check(child.pid, child_birth, uid, gid, None, child_port) != -3 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(check(child.pid, child_birth, uid, gid, None, child_port), -3)
            self.assertEqual(raw(child.pid, uid, gid, child_port), 0)
            os.kill(child.pid, signal.SIGCONT)
            deadline = time.monotonic() + 2.0
            while check(child.pid, child_birth, uid, gid, None, child_port) != 1 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(check(child.pid, child_birth, uid, gid, None, child_port), 1)
            self.assertEqual(raw(child.pid, uid, gid, child_port), 1)
        finally:
            try:
                os.kill(child.pid, signal.SIGCONT)
            except ProcessLookupError:
                pass
            if child.stdin:
                child.stdin.close()
            if child.stdout:
                child.stdout.close()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        self.assertEqual(raw(child.pid, uid, gid, child_port), 0)
        self.assertEqual(check(child.pid, child_birth, uid, gid, None, child_port), -2)

    def test_peer_audit_info_over_unix_socketpair(self):
        class PeerInfo(ctypes.Structure):
            _fields_ = [
                ('pid', ctypes.c_uint32),
                ('uid', ctypes.c_uint32),
                ('gid', ctypes.c_uint32),
                ('pid_version', ctypes.c_int32),
                ('birth_us', ctypes.c_uint64),
                ('path', ctypes.c_char * 4096),
            ]

        fn = self.status.lib.cm_peer_audit_info
        fn.argtypes = [ctypes.c_int, ctypes.POINTER(PeerInfo)]
        fn.restype = ctypes.c_int

        info = PeerInfo()
        self.assertEqual(fn(-1, ctypes.byref(info)), 0)
        sock_a, sock_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with sock_a, sock_b:
            self.assertEqual(fn(sock_a.fileno(), ctypes.byref(info)), 1)
            self.assertEqual(info.pid, os.getpid())
            self.assertEqual(info.uid, os.geteuid())
            self.assertEqual(info.gid, os.getegid())
            self.assertGreater(info.birth_us, 0)
            self.assertTrue(len(info.path) > 0)
            self.assertEqual(
                info.birth_us,
                self.status.process_birth(os.getpid(), os.getuid(), os.getgid()),
            )

    def _client_owner_binding(self):
        class ClientOwner(ctypes.Structure):
            _fields_ = [
                ('pid', ctypes.c_int32),
                ('uid', ctypes.c_uint32),
                ('gid', ctypes.c_uint32),
                ('is_protected_gid', ctypes.c_int32),
                ('birth_us', ctypes.c_uint64),
                ('cs_flags', ctypes.c_uint32),
                ('reserved', ctypes.c_uint32),
                ('team_id', ctypes.c_char * 32),
                ('signing_id', ctypes.c_char * 256),
                ('exe_path', ctypes.c_char * 1024),
            ]

        self.assertEqual(ctypes.sizeof(ClientOwner), 1344)
        self.assertEqual(ClientOwner.pid.offset, 0)
        self.assertEqual(ClientOwner.uid.offset, 4)
        self.assertEqual(ClientOwner.gid.offset, 8)
        self.assertEqual(ClientOwner.is_protected_gid.offset, 12)
        self.assertEqual(ClientOwner.birth_us.offset, 16)
        self.assertEqual(ClientOwner.cs_flags.offset, 24)
        self.assertEqual(ClientOwner.reserved.offset, 28)
        self.assertEqual(ClientOwner.team_id.offset, 32)
        self.assertEqual(ClientOwner.signing_id.offset, 64)
        self.assertEqual(ClientOwner.exe_path.offset, 320)

        fn = self.status.lib.cm_tcp_client_owner
        fn.argtypes = [
            ctypes.c_uint16,
            ctypes.c_uint16,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ClientOwner),
        ]
        fn.restype = ctypes.c_int
        return ClientOwner, fn

    def test_tcp_client_owner_loopback_attribution(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        # Invalid ports and UINT32_MAX expected_uid fail closed with -1.
        self.assertEqual(fn(0, 1234, os.getuid(), 60000 + os.getuid(), ctypes.byref(owner)), -1)
        self.assertEqual(fn(1234, 0, os.getuid(), 60000 + os.getuid(), ctypes.byref(owner)), -1)
        self.assertEqual(fn(1234, 5678, 0xFFFFFFFF, 60000 + os.getuid(), ctypes.byref(owner)), -1)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', gw_port))
                accepted, addr = listener.accept()
                with accepted:
                    client_port = addr[1]
                    protected_gid = 60000 + os.getuid()
                    rc = fn(client_port, gw_port, os.getuid(), protected_gid, ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, os.getpid())
                    self.assertEqual(owner.uid, os.getuid())
                    self.assertEqual(owner.gid, os.getgid())
                    self.assertGreater(owner.birth_us, 0)
                    self.assertEqual(owner.is_protected_gid, 0)
                    self.assertEqual(owner.reserved, 0)
                    self.assertIsInstance(owner.cs_flags, int)
                    self.assertGreaterEqual(owner.cs_flags, 0)
                    self.assertIsInstance(owner.team_id, bytes)
                    self.assertLess(len(owner.team_id), 32)
                    self.assertIsInstance(owner.signing_id, bytes)
                    self.assertLess(len(owner.signing_id), 256)
                    self.assertTrue(len(owner.exe_path) > 0)
                    # Passing our own gid as protected_gid sets is_protected_gid = 1.
                    rc2 = fn(client_port, gw_port, os.getuid(), os.getgid(), ctypes.byref(owner))
                    self.assertEqual(rc2, 1)
                    self.assertEqual(owner.is_protected_gid, 1)
                    # Wrong uid fails closed and leaves output zeroed.
                    rc3 = fn(client_port, gw_port, os.getuid() + 1, protected_gid, ctypes.byref(owner))
                    self.assertEqual(rc3, 0)
                    self.assertEqual(owner.pid, 0)
                    self.assertEqual(owner.is_protected_gid, 0)

    def test_tcp_client_owner_cs_flags_and_team_id_populated(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', gw_port))
                accepted, addr = listener.accept()
                with accepted:
                    rc = fn(addr[1], gw_port, os.getuid(), 0xFFFFFFFF, ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    # On signed macOS binaries (arm64/Apple Silicon or signed x86_64),
                    # CS_OPS_STATUS populates cs_flags without crashing; team_id is safely
                    # NUL-terminated (empty for Apple platform / ad-hoc binaries, 10 chars for DevID).
                    self.assertEqual(owner.reserved, 0)
                    self.assertGreater(owner.cs_flags, 0)
                    self.assertIsInstance(owner.team_id, bytes)
                    self.assertLess(len(owner.team_id), 32)
                    self.assertTrue(len(owner.exe_path) > 0)

    def test_tcp_client_owner_half_closed_tcp_states(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        # Case 1: client calls shutdown(SHUT_WR) -> FIN_WAIT_1 / FIN_WAIT_2.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', gw_port))
                accepted, addr = listener.accept()
                with accepted:
                    client.shutdown(socket.SHUT_WR)
                    self.assertEqual(accepted.recv(1), b'')
                    rc = fn(addr[1], gw_port, os.getuid(), os.getgid(), ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, os.getpid())
                    self.assertEqual(owner.is_protected_gid, 1)

        # Case 2: peer calls shutdown(SHUT_WR) -> client enters CLOSE_WAIT.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', gw_port))
                accepted, addr = listener.accept()
                with accepted:
                    accepted.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1), b'')
                    rc = fn(addr[1], gw_port, os.getuid(), os.getgid(), ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, os.getpid())
                    self.assertEqual(owner.is_protected_gid, 1)

    def test_tcp_client_owner_many_extra_open_fds(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        pipes = []
        try:
            for _ in range(80):
                pipes.append(os.pipe())
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(('127.0.0.1', 0))
                gw_port = listener.getsockname()[1]
                listener.listen(4)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                    client.connect(('127.0.0.1', gw_port))
                    accepted, addr = listener.accept()
                    with accepted:
                        rc = fn(addr[1], gw_port, os.getuid(), os.getgid(), ctypes.byref(owner))
                        self.assertEqual(rc, 1)
                        self.assertEqual(owner.pid, os.getpid())
                        self.assertEqual(owner.is_protected_gid, 1)
        finally:
            for rfd, wfd in pipes:
                os.close(rfd)
                os.close(wfd)

    def test_tcp_client_owner_rejects_ipv6_loopback_and_allows_v4mapped(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        # Pure IPv6 [::1] loopback socket must NEVER falsely match IPv4 attribution query.
        for v6only in (1, 0):
            with self.subTest(v6only=v6only), \
                    socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as listener6:
                listener6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, v6only)
                listener6.bind(('::1', 0))
                gw_port6 = listener6.getsockname()[1]
                listener6.listen(4)
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client6:
                    client6.connect(('::1', gw_port6))
                    accepted6, addr6 = listener6.accept()
                    with accepted6:
                        rc = fn(addr6[1], gw_port6, os.getuid(), os.getgid(), ctypes.byref(owner))
                        self.assertEqual(rc, 0)
                        self.assertEqual(owner.pid, 0)

        # Dual-stack AF_INET6 socket connected to IPv4-mapped ::ffff:127.0.0.1 still matches.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener4:
            listener4.bind(('127.0.0.1', 0))
            gw_port4 = listener4.getsockname()[1]
            listener4.listen(4)
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as client_mapped:
                client_mapped.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                client_mapped.connect(('::ffff:127.0.0.1', gw_port4))
                accepted4, addr4 = listener4.accept()
                with accepted4:
                    rc = fn(addr4[1], gw_port4, os.getuid(), os.getgid(), ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, os.getpid())

    def test_tcp_client_owner_protected_gid_sentinel_never_protected(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.connect(('127.0.0.1', gw_port))
                accepted, addr = listener.accept()
                with accepted:
                    # 0xFFFFFFFF sentinel must attribute the owner while NEVER setting is_protected_gid = 1.
                    rc = fn(addr[1], gw_port, os.getuid(), 0xFFFFFFFF, ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, os.getpid())
                    self.assertEqual(owner.uid, os.getuid())
                    self.assertEqual(owner.gid, os.getgid())
                    self.assertEqual(owner.is_protected_gid, 0)

    def test_tcp_client_owner_cross_pid_and_stopped_process(self):
        ClientOwner, fn = self._client_owner_binding()
        owner = ClientOwner()
        uid, gid = os.getuid(), os.getgid()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            gw_port = listener.getsockname()[1]
            listener.listen(4)
            helper_code = (
                f'import socket, sys; '
                f's = socket.socket(socket.AF_INET, socket.SOCK_STREAM); '
                f's.connect(("127.0.0.1", {gw_port})); '
                f'print(s.getsockname()[1], flush=True); '
                f'sys.stdin.read()'
            )
            child = subprocess.Popen(
                [sys.executable, '-c', helper_code],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            )
            try:
                child_port = int(child.stdout.readline().strip())
                accepted, addr = listener.accept()
                with accepted:
                    self.assertEqual(addr[1], child_port)
                    rc = fn(child_port, gw_port, uid, gid, ctypes.byref(owner))
                    self.assertEqual(rc, 1)
                    self.assertEqual(owner.pid, child.pid)
                    self.assertEqual(owner.uid, uid)
                    self.assertEqual(owner.gid, gid)
                    self.assertEqual(owner.is_protected_gid, 1)
                    self.assertEqual(owner.birth_us, self.status.process_birth(child.pid, uid, gid))
                    self.assertTrue(len(owner.exe_path) > 0)

                    # Stopped (SSTOP) process must fail closed (neither SRUN nor SSLEEP).
                    os.kill(child.pid, signal.SIGSTOP)
                    deadline = time.monotonic() + 2.0
                    while fn(child_port, gw_port, uid, gid, ctypes.byref(owner)) != 0 and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(fn(child_port, gw_port, uid, gid, ctypes.byref(owner)), 0)
                    self.assertEqual(owner.pid, 0)

                    # Resuming restores clean attribution.
                    os.kill(child.pid, signal.SIGCONT)
                    deadline = time.monotonic() + 2.0
                    while fn(child_port, gw_port, uid, gid, ctypes.byref(owner)) != 1 and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertEqual(fn(child_port, gw_port, uid, gid, ctypes.byref(owner)), 1)
                    self.assertEqual(owner.pid, child.pid)
            finally:
                try:
                    os.kill(child.pid, signal.SIGCONT)
                except ProcessLookupError:
                    pass
                if child.stdin:
                    child.stdin.close()
                if child.stdout:
                    child.stdout.close()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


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
