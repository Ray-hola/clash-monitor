"""Exercise the real gateway and parser without changing the user's proxy."""
import asyncio
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.append(str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
import guard


PROFILE = b"""listeners:
  - {port: 7893, listen: 127.0.0.1, type: mixed, proxy: secure}
proxies:
  - {name: one, type: vless, server: a.example, port: 443}
  - {name: two, type: vless, server: b.example, port: 443}
"""


class ReloadTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        folder = tempfile.TemporaryDirectory(dir='/tmp', prefix='cm-test-')
        self.addCleanup(folder.cleanup)
        self.addCleanup(guard.listener_json.cache_clear)
        self.path = pathlib.Path(folder.name, 'config.yaml')
        self.path.write_bytes(PROFILE)
        sock = self.path.with_suffix('.sock')
        self.proxies = {'secure': dict(type='Selector', all=['one', 'two'], now='one'),
                        'one': dict(type='Vless'), 'two': dict(type='Vless')}
        self.reads = 0
        self.during_read = None

        async def controller(reader, writer):
            request = await reader.readuntil(b'\r\n\r\n')
            self.assertTrue(request.startswith(b'GET /proxies '))
            self.reads += 1
            body = json.dumps(dict(proxies=self.proxies)).encode()
            if self.during_read:
                callback, self.during_read = self.during_read, None
                callback()
            writer.write(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        async def echo(reader, writer):
            try:
                while data := await reader.read(1024):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self.controller = await asyncio.start_unix_server(controller, str(sock))
        self.upstream = await asyncio.start_server(echo, '127.0.0.1', 0)
        for server in (self.controller, self.upstream):
            self.addAsyncCleanup(server.wait_closed)
            self.addCleanup(server.close)
        self.app = guard.Application()
        self.gate = self.app.gate = guard.Gate(self.upstream.sockets[0].getsockname()[1],
                                              require_tun=True, require_vpn=True)
        for change in (patch.object(guard, 'CLASH_CONFIG', self.path),
                       patch('guard.managed_mihomo.selected', return_value=False),
                       patch('guard.clash_controller_path', return_value=sock),
                       patch.object(self.app.health, 'probe', return_value=None)):
            change.start()
            self.addCleanup(change.stop)
        self.route = await guard.entry_probe()
        self.assertIsInstance(self.route, str)
        self.app.vpn_context = ('utun4', self.route, None)
        port = await self.gate.start()
        self.addAsyncCleanup(self.gate.close)
        self.gate.update_tun(True, 'utun4', 'fixture')
        self.gate.update_vpn({'ok': True, 'reason': 'fixture'})
        self.gate.healthy()
        self.reader, self.writer = await asyncio.open_connection('127.0.0.1', port)
        self.addAsyncCleanup(self.writer.wait_closed)
        self.addCleanup(self.writer.close)
        await self.round_trip()

    async def round_trip(self):
        self.writer.write(b'alive')
        await self.writer.drain()
        self.assertEqual(await asyncio.wait_for(self.reader.readexactly(5), 1), b'alive')

    def replace(self):
        replacement = self.path.with_suffix('.new')
        replacement.write_bytes(PROFILE)
        replacement.replace(self.path)

    async def assert_revoked(self):
        generation = self.gate.generation
        self.assertIsInstance(await self.app.probe_proxy(generation), guard.ProxyFailure)
        self.app.health.probe.assert_not_awaited()
        self.assertGreater(self.gate.generation, generation)
        self.assertFalse(self.gate.permitted())
        self.assertFalse(self.gate.vpn_ok)
        self.assertIsNone(self.app.vpn_context)
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')

    async def test_identical_rewrites_keep_stream_pool_and_original_leases(self):
        gate = self.gate
        baseline = gate.generation, gate.tun_checked, gate.vpn_checked, gate.last_success
        for change in (lambda: os.utime(self.path), lambda: self.path.write_bytes(PROFILE), self.replace):
            change()
            self.proxies['one']['history'] = [{'delay': self.reads}]
            self.assertIsNone(await self.app.probe_proxy(gate.generation))
            self.assertEqual(self.app.health.probe.await_args.kwargs['generation'], (baseline[0], self.route))
            self.assertEqual((gate.generation, gate.tun_checked, gate.vpn_checked, gate.last_success), baseline)
            await self.round_trip()
        self.assertEqual(self.reads, 4)

    async def test_replacement_during_controller_read_requires_second_live_check(self):
        self.during_read = self.replace
        self.assertIsNone(await self.app.probe_proxy(self.gate.generation))
        self.assertEqual(self.reads, 3)
        await self.round_trip()

    async def test_switch_during_identical_replacement_closes_stream(self):
        def switch():
            self.replace()
            self.proxies['secure']['now'] = 'two'
        self.during_read = switch
        await self.assert_revoked()
        self.assertEqual(self.reads, 3)

    async def test_same_size_new_server_with_original_mtime_closes_stream(self):
        original = self.path.stat().st_mtime_ns
        self.path.write_bytes(PROFILE.replace(b'a.example', b'c.example'))
        os.utime(self.path, ns=(time.time_ns(), original))
        await self.assert_revoked()

    async def test_same_name_new_live_interface_closes_stream(self):
        self.proxies['one']['interface'] = 'other'
        await self.assert_revoked()

    async def test_actual_node_switch_closes_stream(self):
        self.proxies['secure']['now'] = 'two'
        await self.assert_revoked()

    async def test_changed_upstream_selection_behind_same_node_closes_stream(self):
        self.proxies['one']['dialer-proxy'] = 'chain'
        self.proxies['chain'] = dict(type='Selector', all=['a', 'b'], now='a')
        self.proxies.update(a=dict(type='Vless'), b=dict(type='Vless'))
        initial = await guard.entry_probe()
        self.assertIsInstance(initial, str)
        self.app.vpn_context = ('utun4', initial, None)
        self.proxies['chain']['now'] = 'b'
        await self.assert_revoked()

    async def test_direct_nested_dialer_closes_stream(self):
        self.proxies['one']['dialer-proxy'] = 'DIRECT'
        await self.assert_revoked()

    async def test_reload_during_exit_probe_preserves_stream_and_context(self):
        before = self.gate.vpn_checked
        async def sample(*args, **kwargs):
            self.replace()
            return dict(ok=True, reason='fixture')
        with patch.object(self.app.vpn_probe, 'probe', side_effect=sample):
            task = asyncio.create_task(self.app.monitor_vpn())
            try:
                for _ in range(100):
                    if self.gate.vpn_checked > before:
                        break
                    await asyncio.sleep(.01)
                self.assertGreater(self.gate.vpn_checked, before)
                self.assertEqual(self.gate.generation, 0)
                self.assertEqual(self.app.vpn_context, ('utun4', self.route, None))
                await self.round_trip()
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_identical_rewrite_during_tls_retry_keeps_stream(self):
        async def health(*args, **kwargs):
            if not kwargs['retry']:
                self.replace()
                return guard.ProxyFailure('TLS timeout', 'fixture', tls_timeout=True)
        self.app.health.probe.side_effect = health
        self.assertIsNone(await self.app.probe_cycle(self.gate.generation, 5))
        self.assertEqual(self.app.health.probe.await_count, 2)
        self.assertEqual(self.gate.generation, 0)
        await self.round_trip()

    async def test_unchanged_bytes_never_override_unsafe_exit(self):
        self.replace()
        self.gate.update_vpn(dict(ok=False, reason='unsafe'))
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')
        self.assertIsNone(await self.app.probe_proxy(self.gate.generation))
        self.app.health.probe.assert_not_awaited()
        self.assertFalse(self.gate.permitted())

    async def test_unchanged_bytes_never_override_tun_loss(self):
        self.replace()
        self.gate.update_tun(False, '', 'TUN down')
        self.assertFalse(self.gate.permitted())
        self.assertEqual(await asyncio.wait_for(self.reader.read(1), 1), b'')
        await self.assert_revoked()

    async def test_unsafe_branch_closes_stream_without_retry(self):
        self.replace()
        self.proxies['two']['type'] = 'Direct'
        await self.assert_revoked()
        self.assertEqual(self.reads, 2)

    async def test_unreadable_partial_write_closes_stream(self):
        self.path.write_bytes(b'listeners: [')
        await self.assert_revoked()

    async def test_change_during_controller_read_closes_stream(self):
        self.during_read = lambda: self.path.write_bytes(PROFILE.replace(b'a.example', b'c.example'))
        await self.assert_revoked()
        self.assertEqual(self.reads, 2)


if __name__ == '__main__':
    unittest.main()
