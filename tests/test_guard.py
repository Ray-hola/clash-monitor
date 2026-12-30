import asyncio
import copy
import json
import pathlib
import socket
import struct
import subprocess
import sys
import time
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
from guard import Application, Gate, ProxyFailure, TUN_LEASE, validate_entry, tun_configuration, tun_probe, validate_tun_device, gateway_port, save_gateway_port, protected_instances
from firewall import app_arguments, rules, child_args, require_login_session
from guard import CLASH_CONFIG



class LifecycleTests(unittest.TestCase):
    def test_backend_survives_startup_receives_commands_and_quits(self):
        script = pathlib.Path(__file__).resolve().parents[1] / 'Sources/guard.py'
        temporary = tempfile.TemporaryDirectory(prefix='cfc-unit-')
        code = 'import sys,asyncio,pathlib; sys.path.insert(0,sys.argv[1]); import guard; guard.SUPPORT=pathlib.Path(sys.argv[2]); guard.protected_instances=lambda: {}; guard.vpn_check.bounded_check=lambda *a,**kw: asyncio.sleep(0,result=guard.vpn_check.failure("test")); asyncio.run(guard.Application().run())'
        p = subprocess.Popen(['/usr/bin/python3', '-u', '-c', code, str(script.parent), temporary.name], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(1.5)
            self.assertIsNone(p.poll(), 'backend exited before any quit command')
            p.stdin.write(b'{"action":"block"}\n')
            p.stdin.flush()
            time.sleep(0.6)
            p.stdin.write(b'{"action":"quit"}\n')
            p.stdin.flush()
            out, err = p.communicate(timeout=8)
            events = [json.loads(line) for line in out.splitlines()]
            self.assertEqual(p.returncode, 0, err.decode())
            self.assertFalse(any(e['event'] == 'fatal' for e in events), events)
            self.assertTrue(any(e.get('manual') for e in events if e['event'] == 'status'))
            log = pathlib.Path(temporary.name, 'gateway.log').read_text(encoding='utf-8')
            self.assertIn('网关阻断 · 手动断网', log)
        finally:
            if p.poll() is None:
                p.terminate()
                p.communicate(timeout=8)
            temporary.cleanup()


class EndpointTests(unittest.TestCase):
    def test_saved_endpoint_is_stable_and_legacy_instance_can_be_recovered(self):
        with tempfile.TemporaryDirectory() as folder, patch('guard.SUPPORT', pathlib.Path(folder)):
            self.assertEqual(gateway_port({}), 0)
            save_gateway_port(45678)
            self.assertEqual(gateway_port({}), 45678)
            self.assertEqual(gateway_port({'chrome': dict(pid=123, port=55065)}), 55065)
            for value in ('{', '{"version":1,"port":true}', '{"version":1,"port":0}'):
                pathlib.Path(folder, 'gateway.json').write_text(value)
                with self.assertRaises(ValueError):
                    gateway_port({})

    def test_recovery_rejects_unprotected_processes_and_other_chrome_profiles(self):
        import guard
        chrome = str(guard.CHROME)
        rows = '\n'.join([
            '101 501 501 60501 60501 ' + chrome,
            '102 501 501 20 20 /Applications/Claude.app/Contents/MacOS/Claude',
            '103 501 501 60501 60501 ' + chrome,
            '104 501 501 60501 20 /Applications/Claude.app/Contents/MacOS/Claude',
        ])
        args = {'101': chrome + ' --user-data-dir=' + str(guard.PROFILE) + ' --proxy-server=http://127.0.0.1:55065 --disable-quic',
                '103': chrome + ' --user-data-dir=/some/other/profile --proxy-server=http://127.0.0.1:55065'}

        def ps(command, **kwargs):
            return rows if '-axo' in command else args[command[command.index('-p') + 1]]

        with patch('guard.os.getuid', return_value=501), patch('guard.subprocess.check_output', side_effect=ps):
            self.assertEqual(protected_instances(), {'chrome': dict(pid=101, port=55065)})

    def test_chromium_launch_uses_bundled_engine_and_dedicated_profile(self):
        from guard import chromium_paths

        with tempfile.TemporaryDirectory() as folder:
            home = pathlib.Path(folder)
            binary, profile = chromium_paths(home)
            binary.parent.mkdir(parents=True)
            binary.touch()
            executable, args, proxy = app_arguments(SimpleNamespace(pw_dir=folder), 55065, 'chromium')
            self.assertEqual(executable, binary)
            self.assertEqual(proxy, 'http://127.0.0.1:55065')
            self.assertIn('--proxy-server=' + proxy, args)
            self.assertIn('--user-data-dir=' + str(profile), args)
            self.assertIn('--proxy-bypass-list=<-loopback>', args)
            self.assertIn('--disable-quic', args)
            self.assertIn('--force-webrtc-ip-handling-policy=disable_non_proxied_udp', args)
            self.assertNotIn('--no-sandbox', args)

    def test_only_protected_bundled_chromium_with_matching_profile_is_recovered(self):
        import guard

        engine, profile = guard.chromium_paths(guard.HOME)
        rows = '\n'.join([f'101 501 501 60501 60501 {engine}',
                          f'102 501 501 20 20 {engine}',
                          f'103 501 501 60501 60501 {engine}',
                          '104 501 501 60501 60501 /Applications/Chromium.app/Contents/MacOS/Chromium'])
        args = {'101': f'{engine} --user-data-dir={profile} --proxy-server=http://127.0.0.1:55065',
                '103': f'{engine} --user-data-dir=/tmp/another --proxy-server=http://127.0.0.1:55065'}

        def ps(command, **kwargs):
            return rows if '-axo' in command else args[command[command.index('-p') + 1]]

        with patch('guard.os.getuid', return_value=501), patch('guard.subprocess.check_output', side_effect=ps):
            self.assertEqual(protected_instances(), {'chromium': dict(pid=101, port=55065)})


class EndpointLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def finish(self, app):
        if app.gate:
            await app.gate.close()
        if app.check_server:
            app.check_server.close()
            await app.check_server.wait_closed()
        await app.close_panel()
        if app.lock:
            app.lock.close()
        await asyncio.sleep(0.01)

    async def test_controller_reopens_same_endpoint_and_recovers_process_tracking(self):
        with tempfile.TemporaryDirectory() as folder, patch('guard.SUPPORT', pathlib.Path(folder)), patch('guard.emit'):
            first, second = Application(), Application()
            try:
                with patch('guard.protected_instances', return_value={}):
                    await first.setup()
                port = first.gate.server.sockets[0].getsockname()[1]
                await self.finish(first)
                with patch('guard.protected_instances', return_value={'chrome': dict(pid=12345, port=port)}):
                    await second.setup()
                self.assertEqual(second.gate.server.sockets[0].getsockname()[1], port)
                self.assertEqual(second.children, {'chrome': 12345})
                self.assertFalse(second.gate.permitted())
            finally:
                await self.finish(first)
                await self.finish(second)

    async def test_busy_saved_port_refuses_random_replacement(self):
        occupied = await asyncio.start_server(lambda r, w: w.close(), '127.0.0.1', 0)
        port = occupied.sockets[0].getsockname()[1]
        with tempfile.TemporaryDirectory() as folder, patch('guard.SUPPORT', pathlib.Path(folder)), patch('guard.protected_instances', return_value={}):
            app = Application()
            try:
                save_gateway_port(port)
                with self.assertRaisesRegex(ValueError, '原网关端口被占用'):
                    await app.setup()
                self.assertEqual(gateway_port({}), port)
            finally:
                await self.finish(app)
                occupied.close()
                await occupied.wait_closed()


class LoginSessionTests(unittest.TestCase):
    def test_protected_children_enter_desktop_session_before_dropping_identity(self):
        account = SimpleNamespace(pw_uid=501)
        for action in ('_exec', '_probe', '_smoke'):
            args = child_args(action, account, 60501, 45678)
            self.assertEqual(args[:5], ['/bin/launchctl', 'asuser', '501', '/usr/bin/python3', '-I'])
            self.assertIn(action, args)
            self.assertEqual(args[args.index('--gid') + 1], '60501')

    def test_root_session_or_unavailable_keychain_refuses_launch(self):
        state = dict(session_status=0, session_id=123, session_attributes=0x10,
                     keychain_status=0, keychain_flags=7)
        with patch('firewall.login_session_state', return_value=state):
            self.assertEqual(require_login_session(), state)
        for changes in [dict(session_status=-1), dict(session_attributes=1),
                        dict(session_attributes=0x11), dict(keychain_status=-25300),
                        dict(keychain_flags=6), dict(keychain_flags=1)]:
            with self.subTest(changes=changes), patch('firewall.login_session_state', return_value={**state, **changes}):
                with self.assertRaises(RuntimeError):
                    require_login_session()


class FirewallRuleTests(unittest.TestCase):
    def test_rules_are_scoped_to_dedicated_group_and_gateway(self):
        policy = rules(45678, 60501)
        self.assertIn('to 127.0.0.1 port 45678 group 60501 keep state', policy)
        self.assertIn('block return out quick proto { tcp udp } from any to any group 60501', policy)
        self.assertEqual(len(policy.splitlines()), 2)

    def test_invalid_identity_cannot_create_broad_rules(self):
        for port, gid in [(0, 60501), (70000, 60501), (45678, 20), (45678, 0)]:
            with self.assertRaises(ValueError):
                rules(port, gid)


class EntryTests(unittest.TestCase):
    def setUp(self):
        self.listeners = [{'port': 7893, 'listen': '127.0.0.1', 'type': 'mixed', 'proxy': 'Proxy'}]
        self.proxies = {'Proxy': {'type': 'Selector', 'all': ['auto'], 'now': 'auto'},
                        'auto': {'type': 'Fallback', 'all': ['one', 'two'], 'now': 'one'},
                        'one': {'type': 'Vless'}, 'two': {'type': 'Vless'}, 'DIRECT': {'type': 'Direct'}}

    def test_fixed_entry_requires_all_paths_to_be_proxy(self):
        validate_entry(self.listeners, self.proxies)
        self.proxies['auto']['all'].append('DIRECT')
        with self.assertRaises(ValueError):
            validate_entry(self.listeners, self.proxies)

    def test_missing_unbound_or_ambiguous_entry_fails_closed(self):
        for listeners in [[], self.listeners * 2, [{**self.listeners[0], 'listen': '0.0.0.0'}],
                          [{**self.listeners[0], 'proxy': ''}]]:
            with self.assertRaises(ValueError):
                validate_entry(listeners, self.proxies)

    def test_unknown_missing_or_circular_proxy_fails_closed(self):
        for key, value in [('one', {'type': 'Direct'}), ('one', {'type': 'Unknown'}),
                           ('auto', {'type': 'Fallback', 'all': ['Proxy'], 'now': 'Proxy'}),
                           ('auto', {'type': 'Fallback', 'all': ['one'], 'now': 'missing'})]:
            proxies = copy.deepcopy(self.proxies)
            proxies[key] = value
            with self.assertRaises(ValueError):
                validate_entry(self.listeners, proxies)

    def test_shared_groups_are_verified_once_and_hidden_invalid_paths_rejected(self):
        class CountingProxies(dict):
            reads = 0

            def get(self, *args):
                self.reads += 1
                return super().get(*args)

        proxies = CountingProxies({'leaf': {'type': 'Vless'}})
        child = 'leaf'
        for level in range(20):
            name = f'group-{level}'
            proxies[name] = dict(type='Selector', now=child, all=[child, child])
            child = name
        listeners = [{**self.listeners[0], 'proxy': child}]
        validate_entry(listeners, proxies)
        self.assertEqual(proxies.reads, len(proxies))
        proxies['group-0']['all'].append('DIRECT')
        with self.assertRaises(ValueError):
            validate_entry(listeners, proxies)
        proxies['group-0']['all'] = [child]
        proxies['group-0']['now'] = child
        with self.assertRaises(ValueError):
            validate_entry(listeners, proxies)


class ListenerCacheTests(unittest.TestCase):
    def test_route_change_invalidates_pool_but_latency_history_does_not(self):
        import guard
        with tempfile.TemporaryDirectory() as directory:
            config = pathlib.Path(directory, 'config.yaml')
            config.write_text(json.dumps([dict(port=7893, listen='127.0.0.1', type='mixed', proxy='secure')]))
            proxies = {'secure': dict(type='Selector', now='one', all=['one', 'two']),
                       'one': dict(type='Vless'), 'two': dict(type='Vless')}
            with patch('guard.CLASH_CONFIG', config), patch('guard.managed_mihomo.selected', return_value=False), patch('guard.clash_proxies', return_value=proxies), patch('guard.subprocess.run', side_effect=lambda *a, **kw: SimpleNamespace(returncode=0, stdout=config.read_text())):
                first = guard.inspect_entry()
                proxies['one']['history'] = [{'delay': 123}]
                self.assertEqual(guard.inspect_entry(), first)
                proxies['secure']['now'] = 'two'
                self.assertNotEqual(guard.inspect_entry(), first)
        guard.listener_json.cache_clear()

    def test_cached_metadata_never_caches_live_proxy_safety(self):
        import guard
        with tempfile.TemporaryDirectory() as directory:
            config = pathlib.Path(directory, 'config.yaml')
            listeners = [dict(port=7893, listen='127.0.0.1', type='mixed', proxy='secure')]
            config.write_text(json.dumps(listeners))
            def parse(command, **kwargs):
                return SimpleNamespace(returncode=0, stdout=config.read_text())
            proxies = {'secure': dict(type='Selector', now='node', all=['node']),
                       'node': dict(type='Vless')}
            with patch('guard.CLASH_CONFIG', config), patch('guard.managed_mihomo.selected', return_value=False), patch('guard.subprocess.run', side_effect=parse) as parser, patch('guard.clash_proxies', return_value=proxies) as live:
                self.assertTrue(guard.inspect_entry())
                proxies['node']['type'] = 'Direct'
                with self.assertRaises(ValueError):
                    guard.inspect_entry()
                self.assertEqual(parser.call_count, 1)
                self.assertEqual(live.call_count, 2)
        guard.listener_json.cache_clear()

    def test_cache_tracks_file_replacement_and_returns_independent_metadata(self):
        import guard
        with tempfile.TemporaryDirectory() as directory:
            config = pathlib.Path(directory, 'config.yaml')
            config.write_text('[{"proxy":"one"}]')
            def parse(command, **kwargs):
                return SimpleNamespace(returncode=0, stdout=config.read_text())
            with patch('guard.CLASH_CONFIG', config), patch('guard.managed_mihomo.selected', return_value=False), patch('guard.subprocess.run', side_effect=parse) as parser:
                first = guard.entry_listeners()
                first[0]['proxy'] = 'changed by caller'
                self.assertEqual(guard.entry_listeners()[0]['proxy'], 'one')
                self.assertEqual(parser.call_count, 1)
                replacement = config.with_suffix('.new')
                replacement.write_text('[{"proxy":"two"}]')
                replacement.replace(config)
                self.assertEqual(guard.entry_listeners()[0]['proxy'], 'two')
                self.assertEqual(parser.call_count, 2)
        guard.listener_json.cache_clear()

    def test_config_change_during_parse_fails_closed(self):
        import guard
        with tempfile.TemporaryDirectory() as directory:
            config = pathlib.Path(directory, 'config.yaml')
            config.write_text('before')
            def parse(command, **kwargs):
                config.write_text('changed during parsing')
                return SimpleNamespace(returncode=0, stdout='[]')
            with patch('guard.CLASH_CONFIG', config), patch('guard.managed_mihomo.selected', return_value=False), patch('guard.subprocess.run', side_effect=parse):
                with self.assertRaisesRegex(ValueError, '配置发生变化'):
                    guard.entry_listeners()
        guard.listener_json.cache_clear()


class TunStateTests(unittest.TestCase):
    def setUp(self):
        self.tun = {'enable': True, 'device': 'utun4', 'auto-route': True,
                    'inet4-address': ['198.18.0.1/30']}
        self.interface = 'utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 9000\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xfffffffc\n'
        self.route = 'route to: 1.1.1.1\n  interface: utun4\n'

    def test_tun_requires_explicit_runtime_enable_and_auto_route(self):
        for value in ({}, {'enable': False}, {**self.tun, 'enable': 'true'},
                      {**self.tun, 'auto-route': False}, {**self.tun, 'device': 'en0'}):
            with self.assertRaises(ValueError):
                tun_configuration({'tun': value})

    def test_runtime_tun_device_address_and_route_agree(self):
        device, tun = tun_configuration({'tun': self.tun})
        validate_tun_device(device, tun, self.interface, self.route)

    def test_stale_interface_wrong_address_or_physical_route_rejected(self):
        for interface, route in [
            (self.interface.replace('UP,', ''), self.route),
            (self.interface.replace('RUNNING,', ''), self.route),
            (self.interface.replace('198.18.0.1', '10.0.0.1'), self.route),
            (self.interface, self.route.replace('utun4', 'en0')),
        ]:
            with self.assertRaises(ValueError):
                validate_tun_device('utun4', self.tun, interface, route)


class TunProbeTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_route_only_timeouts_retry_and_never_fall_back_on_mismatch(self):
        import guard
        def inspect():
            guard.check_kernel_route('utun4')
            return 'utun4'
        for observed, ok, count in [([-2, 1], True, 2), ([-2, 0], False, 2),
                                    ([0], False, 1), ([-1], False, 1), ([-2, -2], False, 2)]:
            with patch('guard.inspect_tun', side_effect=inspect), \
                 patch('guard._native_route', side_effect=observed) as read:
                result = await tun_probe()
                self.assertEqual(result[0], ok)
                self.assertEqual(read.call_count, count)
                self.assertEqual(read.call_args_list[0].args, (b'utun4', 300))
                if count == 2:
                    self.assertLessEqual(read.call_args.args[1], 1100)

    async def test_unreachable_controller_and_invalid_payload_fail_closed(self):
        for error in (OSError('controller unavailable'), ValueError('Clash 未启用 TUN')):
            with patch('guard.inspect_tun', side_effect=error):
                ok, device, reason = await tun_probe()
                self.assertFalse(ok)
                self.assertEqual(device, '')
                self.assertIn('已断网', reason)


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.received = []
        self.writers = set()
        self.pause = asyncio.Event()

        async def upstream(reader, writer):
            self.writers.add(writer)
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    self.received.append(data)
                    writer.write(data)
                    await writer.drain()
            finally:
                self.writers.discard(writer)
                writer.close()

        self.upstream = await asyncio.start_server(upstream, '127.0.0.1', 0)
        self.gate = Gate(self.upstream.sockets[0].getsockname()[1])
        self.port = await self.gate.start()

    async def asyncTearDown(self):
        await self.gate.close()
        self.upstream.close()
        await self.upstream.wait_closed()
        for writer in tuple(self.writers):
            writer.close()
        await asyncio.sleep(0.01)

    async def connect(self):
        return await asyncio.open_connection('127.0.0.1', self.port)

    async def test_startup_closed_and_no_upstream_bytes(self):
        reader, writer = await self.connect()
        writer.write(b'CONNECT destination.invalid:443 HTTP/1.1\r\n\r\n')
        await writer.drain()
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(1), 0.15)
        self.assertEqual(self.received, [])
        writer.close()

    async def test_relay_then_block_existing_and_new_connections_then_recover(self):
        self.gate.healthy()
        reader, writer = await self.connect()
        writer.write(b'first')
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(5), 1), b'first')
        self.gate.block('simulated proxy failure')
        self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
        writer.close()
        reader2, writer2 = await self.connect()
        writer2.write(b'resume-same-socket')
        await writer2.drain()
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(reader2.read(1), 0.15)
        self.assertNotIn(b'resume-same-socket', self.received)
        self.gate.healthy()
        self.assertEqual(await asyncio.wait_for(reader2.readexactly(18), 1), b'resume-same-socket')
        writer2.close()
        reader3, writer3 = await self.connect()
        writer3.write(b'again')
        await writer3.drain()
        self.assertEqual(await asyncio.wait_for(reader3.readexactly(5), 1), b'again')
        writer3.close()

    async def test_upstream_crash_never_connects_to_another_port(self):
        self.gate.healthy()
        self.upstream.close()
        await self.upstream.wait_closed()
        reader, writer = await self.connect()
        self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
        self.assertFalse(self.gate.permitted())
        writer.close()

    async def test_browser_connection_reset_does_not_disconnect_other_tabs(self):
        self.gate.healthy()
        reader, writer = await self.connect()
        writer.write(b'tab')
        await writer.drain()
        self.assertEqual(await reader.readexactly(3), b'tab')
        writer.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        writer.transport.abort()
        await asyncio.sleep(0.1)
        self.assertTrue(self.gate.permitted())
        reader2, writer2 = await self.connect()
        writer2.write(b'other')
        await writer2.drain()
        self.assertEqual(await asyncio.wait_for(reader2.readexactly(5), 1), b'other')
        writer2.close()

    async def test_manual_block_cannot_be_overridden_by_health_success(self):
        self.gate.manual = True
        self.gate.block('manual')
        self.gate.healthy()
        self.assertFalse(self.gate.permitted())

    async def test_manual_offline_request_resumes_on_same_socket(self):
        self.gate.manual = True
        self.gate.block('manual')
        reader, writer = await self.connect()
        request = b'CONNECT test.invalid:443 HTTP/1.1\r\n\r\n'
        writer.write(request)
        await writer.drain()
        self.gate.healthy()
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(1), 0.15)
        self.assertEqual(self.received, [])
        self.assertEqual(len(self.writers), 0, 'no upstream connection while manually blocked')
        self.gate.manual = False
        self.gate.healthy()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(len(request)), 1), request)
        writer.close()

    async def test_pending_requests_have_timeout_and_close_with_gateway(self):
        with patch('guard.RECOVERY_WAIT', 0.05):
            reader, writer = await self.connect()
            self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
            writer.close()
        reader, writer = await self.connect()
        await asyncio.sleep(0.02)
        await self.gate.close()
        self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
        self.assertEqual(self.received, [])
        writer.close()

    async def test_pending_limit_bounds_offline_connections(self):
        clients = []
        with patch('guard.MAX_PENDING', 2):
            try:
                for _ in range(2):
                    clients.append(await self.connect())
                await asyncio.sleep(0.02)
                self.assertEqual(len(self.gate.pending), 2)
                reader, writer = await self.connect()
                clients.append((reader, writer))
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                self.assertEqual(self.received, [])
            finally:
                for reader, writer in clients:
                    writer.close()

    async def test_stale_health_revokes_permission(self):
        self.gate.healthy()
        self.gate.last_success = time.monotonic() - 10
        self.assertFalse(self.gate.permitted())

    async def test_tun_off_closes_both_apps_even_when_proxy_is_healthy(self):
        self.gate.require_tun = True
        self.gate.update_tun(True, 'utun4', 'TUN enabled')
        self.gate.healthy()
        clients = [await self.connect(), await self.connect()]
        for reader, writer in clients:
            writer.write(b'active')
            await writer.drain()
            self.assertEqual(await asyncio.wait_for(reader.readexactly(6), 1), b'active')
        self.gate.update_tun(False, '', 'TUN disabled')
        self.gate.healthy()  # A good proxy must never bypass the TUN requirement.
        self.assertFalse(self.gate.permitted())
        for reader, writer in clients:
            self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
            writer.close()
        reader, writer = await self.connect()
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(reader.read(1), 0.15)
        writer.close()

    async def test_tun_stale_or_initially_unknown_prevents_networking(self):
        self.gate.require_tun = True
        self.gate.healthy()
        self.assertFalse(self.gate.permitted())
        self.gate.update_tun(True, 'utun4', 'enabled')
        self.gate.healthy()
        self.assertTrue(self.gate.permitted())
        self.gate.tun_checked = time.monotonic() - TUN_LEASE - 0.01
        self.assertFalse(self.gate.permitted())
        self.gate.update_tun(True, 'utun4', 'rechecked')
        self.assertFalse(self.gate.permitted(), 'fresh TUN alone must not bypass proxy rechecks after expiry')

    async def test_monitor_requires_tun_and_two_new_proxy_successes_after_recovery(self):
        app = Application()
        app.gate = self.gate
        app.gate.require_tun = True
        app.firewall_ok = True
        state = {'tun': True}

        async def fake_tun():
            return state['tun'], 'utun4' if state['tun'] else '', 'enabled' if state['tun'] else 'disabled'

        async def good_proxy(port, retry=False, generation=None):
            return None

        async def until(predicate, timeout=4):
            deadline = time.monotonic() + timeout
            while not predicate():
                self.assertLess(time.monotonic(), deadline)
                await asyncio.sleep(0.02)

        with patch('guard.tun_probe', side_effect=fake_tun), patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=good_proxy):
            tasks = [asyncio.create_task(app.monitor_tun()), asyncio.create_task(app.monitor())]
            try:
                await until(self.gate.permitted)
                state['tun'] = False
                await until(lambda: not self.gate.tun_ok)
                self.assertFalse(self.gate.permitted())
                self.assertEqual(app.good, 0)
                clients = [await self.connect(), await self.connect()]
                for index, (reader, writer) in enumerate(clients):
                    writer.write(('waiting-%d' % index).encode())
                    await writer.drain()
                await asyncio.sleep(0.05)
                self.assertEqual(self.received, [])
                state['tun'] = True
                await until(lambda: self.gate.tun_current())
                self.assertFalse(self.gate.permitted())
                await until(lambda: app.good == 1)
                self.assertFalse(self.gate.permitted())
                self.assertEqual(self.received, [])
                await until(self.gate.permitted)
                for index, (reader, writer) in enumerate(clients):
                    payload = ('waiting-%d' % index).encode()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(len(payload)), 1), payload)
                    writer.close()
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    async def test_entry_policy_failure_disconnects_both_clients(self):
        app = Application()
        app.gate = self.gate
        self.gate.require_tun = True
        self.gate.update_tun(True, 'utun4', 'enabled')
        self.gate.healthy()
        app.firewall_ok = True
        clients = [await self.connect(), await self.connect()]
        for reader, writer in clients:
            writer.write(b'ok')
            await writer.drain()
            self.assertEqual(await reader.readexactly(2), b'ok')
        failure = ProxyFailure('entry policy failed', 'contains DIRECT')
        with patch('guard.entry_probe', return_value=failure), self.assertLogs('cfc.gateway') as logs:
            task = asyncio.create_task(app.monitor())
            try:
                for reader, writer in clients:
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                    writer.close()
                self.assertFalse(self.gate.permitted())
                self.assertIn('contains DIRECT', '\n'.join(logs.output))
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_proxy_probe_started_before_tun_loss_cannot_reopen_gate(self):
        app = Application()
        app.gate = self.gate
        app.gate.require_tun = True
        app.gate.update_tun(True, 'utun4', 'enabled')
        app.firewall_ok = True
        app.good = 1
        started, release = asyncio.Event(), asyncio.Event()

        async def delayed_probe(port, retry=False, generation=None):
            started.set()
            await release.wait()
            return None

        with patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=delayed_probe):
            task = asyncio.create_task(app.monitor())
            try:
                await asyncio.wait_for(started.wait(), 1)
                self.gate.update_tun(False, '', 'disabled')
                self.gate.update_tun(True, 'utun4', 'enabled again')
                release.set()
                await asyncio.sleep(0.05)
                self.assertFalse(self.gate.permitted())
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_tls_retry_preserves_existing_socket_and_renews_health(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.healthy()
        last_success = self.gate.last_success
        reader, writer = await self.connect()
        started, release = asyncio.Event(), asyncio.Event()

        async def proxy(port, retry=False, generation=None):
            if not retry:
                return ProxyFailure('TLS timeout', 'curl_exit=28', tls_timeout=True)
            started.set()
            await release.wait()
            return None

        with patch('guard.entry_probe', return_value=None) as entry, patch.object(app.health, 'probe', side_effect=proxy), self.assertLogs('cfc.gateway') as logs:
            task = asyncio.create_task(app.monitor())
            try:
                await asyncio.wait_for(started.wait(), 1)
                self.assertEqual(entry.await_count, 2)
                self.assertEqual(self.gate.last_success, last_success)
                writer.write(b'during retry')
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(12), 1), b'during retry')
                release.set()
                writer.write(b'after retry')
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(11), 1), b'after retry')
                self.assertGreater(self.gate.last_success, last_success)
                self.assertIn('curl_exit=28', '\n'.join(logs.output))
                self.assertIn('重试成功', '\n'.join(logs.output))
            finally:
                writer.close()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_offline_tls_retries_automatically_restore_pending_connection(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.block('TLS timeout')
        reader, writer = await self.connect()
        writer.write(b'recovered')
        await writer.drain()
        calls = []

        async def proxy(port, retry=False, generation=None):
            calls.append(retry)
            self.assertTrue(retry, 'offline probes must use the longer handshake timeout')
            if len(calls) == 1:
                return ProxyFailure('TLS timeout', 'curl_exit=28', tls_timeout=True)
            if len(calls) == 2:
                self.assertFalse(self.gate.permitted(), 'one successful retry cannot reopen the gate')
            return None

        with patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=proxy), self.assertLogs('cfc.gateway') as logs:
            task = asyncio.create_task(app.monitor())
            try:
                self.assertEqual(await asyncio.wait_for(reader.readexactly(9), 4), b'recovered')
                self.assertGreaterEqual(len(calls), 3)
                self.assertTrue(self.gate.permitted())
                self.assertIn('网关自动恢复', '\n'.join(logs.output))
            finally:
                writer.close()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_repeated_tls_timeout_blocks_when_last_success_expires(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.healthy()
        reader, writer = await self.connect()
        writer.write(b'up')
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 1), b'up')
        last_success = self.gate.last_success
        failure = ProxyFailure('TLS timeout', 'curl_exit=28', tls_timeout=True)
        with patch('guard.PROXY_LEASE', 0.25), patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', return_value=failure) as probe, self.assertLogs('cfc.gateway'):
            task = asyncio.create_task(app.monitor())
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                self.assertEqual([call.kwargs['retry'] for call in probe.await_args_list[:2]],
                                 [False, True])
                self.assertEqual(sum(call.kwargs['retry'] for call in probe.await_args_list), 1)
                self.assertEqual(self.gate.last_success, last_success)
                self.assertGreaterEqual(time.monotonic() - last_success, 0.25)
            finally:
                writer.close()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_retry_can_finish_after_idle_lease_without_watchdog_closing_stream(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.healthy()
        self.gate.last_success -= 0.1
        old_success = self.gate.last_success
        generation = self.gate.generation
        reader, writer = await self.connect()
        retry_started = asyncio.Event()
        async def probe(port, retry=False, generation=None):
            if not retry:
                await asyncio.sleep(0.2)
                return ProxyFailure('timeout', 'fixture', request_timeout=True)
            retry_started.set()
            await asyncio.sleep(0.4)
            return None
        with patch('guard.PROXY_LEASE', 0.25), patch('guard.PROBE_CYCLE_BUDGET', 1), patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=probe), patch('guard.emit'):
            tasks = [asyncio.create_task(app.monitor()), asyncio.create_task(app.status_loop())]
            try:
                await asyncio.wait_for(retry_started.wait(), 1)
                await asyncio.sleep(0.32)  # The watchdog has checked the expired idle lease.
                writer.write(b'still connected')
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(15), 1), b'still connected')
                await asyncio.sleep(0.1)
                self.assertGreater(self.gate.last_success, old_success)
                self.assertEqual(self.gate.generation, generation)
                self.assertEqual(self.gate.probe_deadline, 0)
                self.assertTrue(self.gate.permitted())
            finally:
                writer.close()
                for task in tasks: task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

    async def test_stalled_cycle_is_bounded_and_cannot_keep_stream_open(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.healthy()
        old_success = self.gate.last_success
        reader, writer = await self.connect()
        async def stalled(*args, **kwargs):
            await asyncio.Event().wait()
        with patch('guard.PROXY_LEASE', 0.05), patch('guard.PROBE_CYCLE_BUDGET', 0.15), patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=stalled):
            task = asyncio.create_task(app.monitor())
            try:
                self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b'')
                self.assertLess(time.monotonic() - old_success, 0.5)
                self.assertFalse(self.gate.permitted())
                self.assertEqual(self.gate.probe_deadline, 0)
            finally:
                writer.close()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_vpn_failure_revokes_inflight_retry_immediately(self):
        self.gate.require_vpn = True
        self.gate.update_vpn(dict(ok=True, reason='valid'))
        self.gate.healthy()
        self.gate.probe_deadline = time.monotonic() + 9
        reader, writer = await self.connect()
        writer.write(b'up')
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b'up')
        self.gate.update_vpn(dict(ok=False, reason='VPN failed'))
        self.assertEqual(self.gate.probe_deadline, 0)
        self.assertEqual(await asyncio.wait_for(reader.read(1), 0.2), b'')
        writer.close()

    async def test_response_timeout_retries_without_closing_healthy_stream(self):
        app = Application()
        app.gate = self.gate
        app.firewall_ok = True
        self.gate.healthy()
        generation = self.gate.generation
        reader, writer = await self.connect()
        retried = asyncio.Event()
        release = asyncio.Event()
        async def proxy(port, retry=False, generation=None):
            if not retry:
                return ProxyFailure('response timeout', 'curl_exit=28', request_timeout=True)
            retried.set()
            await release.wait()
            return None
        with patch('guard.entry_probe', return_value=None), patch.object(app.health, 'probe', side_effect=proxy):
            task = asyncio.create_task(app.monitor())
            try:
                await asyncio.wait_for(retried.wait(), 1)
                writer.write(b'alive')
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.readexactly(5), 1), b'alive')
                release.set()
                await asyncio.sleep(0.01)
                self.assertEqual(self.gate.generation, generation)
                self.assertTrue(self.gate.permitted())
            finally:
                writer.close()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)


if __name__ == '__main__':
    unittest.main()
