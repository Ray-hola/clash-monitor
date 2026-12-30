"""Use local fixtures only. No requests to the Mac's proxy or its subscription."""
import asyncio
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import failover
import guard

URL = 'http://www.gstatic.com/generate_204'
ENTRY = [dict(type='mixed', listen='127.0.0.1', port=7893, proxy='mine')]
NODES = dict(mine=dict(type='Selector', all=['switch', 'aa', 'bb'], now='switch'),
             switch=dict(type='Fallback', all=['aa', 'bb'], now='aa', testUrl=URL),
             aa=dict(type='Vless', extra={URL:dict(alive=True, history=[dict(delay=10)])}),
             bb=dict(type='Vless', extra={URL:dict(alive=False, history=[dict(delay=0)])}),
             GLOBAL=dict(type='Selector', now='aa', all=['mine', 'aa']))


class Config:
    def setup_config(self):
        folder = tempfile.TemporaryDirectory(dir='/private/tmp')
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / 'test.yaml'
        self.doc = dict(listeners=ENTRY, proxies=[dict(name=k, type='vless', server=k+'.test',
                          port=443, uuid='fixture-secret') for k in ('aa', 'bb')])
        self.write()
        self.nodes = copy.deepcopy(NODES)
        for p in (patch.object(guard, 'CLASH_CONFIG', self.path), patch.object(guard, 'SUPPORT', self.root),
                  patch.object(guard, 'clash_proxies', side_effect=lambda: copy.deepcopy(self.nodes)),
                  patch('guard.managed_mihomo.selected', return_value=False)):
            p.start()
            self.addCleanup(p.stop)
        self.route, self.view = guard.inspect_entry(enroll=True)
        self.pin = self.view.pin
        self.api = Mock(side_effect=self.request)
        p = patch('failover._request', self.api)
        p.start()
        self.addCleanup(p.stop)

    def write(self):
        self.path.write_text(json.dumps(self.doc))

    def request(self, core, method, path, payload=None, **kwargs):
        if path == '/configs' and method == 'GET':
            return dict(mode='global')
        if method == 'PUT':
            self.assertEqual((path, payload), ('/proxies/mine', {'name':'switch'}))
            self.nodes['mine']['now'] = payload['name']
            return {}
        if path.startswith('/proxies/aa/delay?'):
            raise TimeoutError
        if path.startswith('/proxies/bb/delay?'):
            return dict(delay=90)
        self.fail(path)


class TrustTests(Config, unittest.TestCase):
    def setUp(self):
        self.setup_config()

    def test_documented_command_in_isolated_python(self):
        script = self.root / 'failover.py'
        script.write_bytes((ROOT / 'Sources/failover.py').read_bytes())
        (self.root / 'guard.py').write_text(
            "from pathlib import Path\n"
            "from types import SimpleNamespace\n"
            "SUPPORT = Path(__file__).resolve().parent\n"
            "def inspect_entry(*, enroll):\n"
            "    assert enroll is True\n"
            f"    return None, SimpleNamespace(automatic=True, pin={self.pin!r})\n")
        command = [sys.executable, '-IB', str(script)]
        invalid = subprocess.run(command, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn('仅支持 --trust-current-fallback', invalid.stderr)
        self.assertIsNone(failover.read_pin(self.root))
        result = subprocess.run(command + ['--trust-current-fallback'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(failover.read_pin(self.root), self.pin)

    def test_pin_is_private_no_names_and_not_replaced_on_change(self):
        failover.enroll(guard)
        p = self.root / failover.FILE
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)
        self.assertEqual(p.read_text(), self.pin + '\n')
        self.doc['proxies'][1]['uuid'] = 'changed'
        self.write()
        with self.assertRaises(FileExistsError):
            failover.enroll(guard)
        self.assertEqual(failover.read_pin(self.root), self.pin)
        p.chmod(0o644)
        with self.assertRaises(ValueError):
            failover.read_pin(self.root)

    def test_pin_rejects_changed_nodes_even_under_same_name(self):
        self.doc['proxies'][0]['server'] = 'different.example'
        self.write()
        with self.assertRaisesRegex(ValueError, '可信节点'):
            guard.inspect_entry(pin=self.pin)

    def test_metric_noise_is_not_route_change_but_switch_is(self):
        self.nodes['aa']['extra'][URL]['alive'] = False
        self.assertEqual(guard.inspect_entry(pin=self.pin)[0], self.route)
        self.nodes['switch']['now'] = 'bb'
        self.assertNotEqual(guard.inspect_entry(pin=self.pin)[0], self.route)
        self.nodes['switch']['all'].append('DIRECT')
        with self.assertRaises(ValueError):
            guard.inspect_entry(pin=self.pin)

    def test_restore_only_the_dedicated_selector(self):
        self.nodes['mine']['now'] = 'bb'
        view = guard.inspect_entry(pin=self.pin)[1]
        self.assertFalse(view.automatic)
        failover.maintain(guard, view, lambda: True)
        self.assertEqual(self.nodes, NODES)
        self.assertEqual([c.args[2] for c in self.api.call_args_list if c.args[1]=='PUT'], ['/proxies/mine'])

    def test_shared_fallback_allows_only_restoring_the_private_selector(self):
        self.nodes['GLOBAL'].update(now='switch', all=['mine', 'switch', 'aa'])
        expected = copy.deepcopy(self.nodes)
        self.nodes['mine']['now'] = 'bb'
        view = guard.inspect_entry(pin=self.pin)[1]
        self.assertIn('已恢复可信自动组', failover.maintain(guard, view, lambda: True))
        self.assertEqual(self.nodes, expected)
        # An already automatic shared fallback must not be actively probed.
        with self.assertRaisesRegex(ValueError, failover.UNSHARED):
            failover.maintain(guard, self.view, lambda: True)
        self.assertEqual([c.args[2] for c in self.api.call_args_list if c.args[2] != '/configs'],
                         ['/proxies/mine'])

    def test_shared_selector_or_drift_during_fixed_choice_never_write(self):
        self.nodes['mine']['now'] = 'bb'
        self.nodes['GLOBAL'].update(now='switch', all=['mine', 'switch', 'aa'])
        view = guard.inspect_entry(pin=self.pin)[1]
        base = copy.deepcopy(self.nodes)
        for case in ('direct', 'group', 'dialer', 'pool_dialer', 'invalid_leaf', 'selection', 'pin'):
            with self.subTest(case=case):
                self.nodes = copy.deepcopy(base)
                if case == 'direct':
                    self.nodes['GLOBAL']['now'] = 'mine'
                elif case == 'group':
                    self.nodes['other'] = dict(type='Selector', now='aa', all=['aa', 'mine'])
                elif case == 'dialer':
                    self.nodes['other'] = {'type':'Vless', 'dialer-proxy':'mine'}
                elif case == 'pool_dialer':
                    self.nodes['other'] = {'type':'Vless', 'dialer-proxy':'switch'}
                elif case == 'invalid_leaf':
                    self.nodes['switch']['now'] = 'DIRECT'
                elif case == 'selection':
                    self.nodes['mine']['now'] = 'aa'
                else:
                    self.doc['proxies'][1]['uuid'] = 'replaced'
                    self.write()
                with self.assertRaises(ValueError):
                    failover.maintain(guard, view, lambda: True)
        self.assertTrue(all(c.args[2]=='/configs' for c in self.api.call_args_list))

    def test_manual_stop_during_selector_review_cancels_write(self):
        self.nodes['mine']['now'] = 'bb'
        self.nodes['GLOBAL'].update(now='switch', all=['mine', 'switch', 'aa'])
        view = guard.inspect_entry(pin=self.pin)[1]
        with self.assertRaisesRegex(ValueError, '暂停复查'):
            failover.maintain(guard, view, Mock(side_effect=[True, False]))
        self.assertTrue(all(c.args[1] == 'GET' for c in self.api.call_args_list))

    def test_controller_ack_without_readback_is_not_recovery(self):
        self.nodes['mine']['now'] = 'bb'
        self.nodes['GLOBAL'].update(now='switch', all=['mine', 'switch', 'aa'])
        view = guard.inspect_entry(pin=self.pin)[1]
        self.api.side_effect = lambda core, method, path, payload=None: (
            {} if method == 'PUT' else self.request(core, method, path, payload))
        with self.assertRaisesRegex(ValueError, '路径已变化'):
            failover.maintain(guard, view, lambda: True)
        self.assertEqual([c.args[2] for c in self.api.call_args_list if c.args[1]=='PUT'], ['/proxies/mine'])
        self.assertEqual(self.nodes['mine']['now'], 'bb')

    def test_shared_global_rule_mode_and_drift_never_write(self):
        self.assertFalse(failover.isolated(self.view, self.nodes, ENTRY, 'rule'))
        self.assertFalse(failover.isolated(self.view, self.nodes, ENTRY + ENTRY, 'global'))
        self.nodes['GLOBAL']['now'] = 'mine'
        with self.assertRaises(ValueError):
            failover.maintain(guard, self.view, lambda:True)
        self.nodes['GLOBAL']['now'] = 'aa'
        self.nodes['shared'] = dict(type='Selector', all=['mine'], now='mine')
        with self.assertRaises(ValueError):
            failover.maintain(guard, self.view, lambda:True)
        del self.nodes['shared']
        self.nodes['mine']['now'] = 'bb'
        with self.assertRaises(ValueError):
            failover.maintain(guard, self.view, lambda:True)
        self.assertTrue(all(c.args[2]=='/configs' for c in self.api.call_args_list))

    def test_retest_failed_leaf_and_backup_without_selecting_leaf(self):
        self.assertIn('有响应', failover.maintain(guard, self.view, lambda:True))
        self.assertEqual(self.nodes, NODES)
        self.assertEqual([c.args[2].split('?')[0] for c in self.api.call_args_list if 'delay' in c.args[2]],
                         ['/proxies/aa/delay', '/proxies/bb/delay'])
        self.assertFalse(any(c.args[1]=='PUT' for c in self.api.call_args_list))

    def test_untrusted_url_no_active_test(self):
        self.nodes['switch']['testUrl'] = 'http://127.0.0.1/private'
        view = guard.inspect_entry(enroll=True)[1]
        self.assertIn('自身', failover.maintain(guard, view, lambda:True))
        self.assertEqual(self.api.call_count, 1)

    def test_exit_service_limit_is_not_node_outage(self):
        report = dict(exit=dict(diagnostics=[dict(kind='http_status', http=429),dict(kind='rate_limited_skip')]))
        self.assertFalse(failover.transport_failure(report))
        self.assertIn('限流', failover.exit_note(report, self.view))
        report['exit']['diagnostics'] = [dict(kind='timeout'),dict(kind='connect_or_tls')]
        self.assertTrue(failover.transport_failure(report))
        self.assertNotIn('未响应',failover.exit_note(report,self.view))
        self.nodes['switch']['now'] = 'bb'
        self.assertIn('节点 2 未响应',failover.exit_note(report,guard.inspect_entry(pin=self.pin)[1]))

    def test_cold_service_creates_queue_on_running_loop(self):
        src = "import sys,asyncio,pathlib;sys.path.insert(0,sys.argv[1]);import resident\n"
        src += """s=resident.Server(pathlib.Path(sys.argv[2]))
async def run():
    await s.start()
    try:
        await asyncio.wait_for(s.commands.get(),0.05)
    except asyncio.TimeoutError: pass
    finally: await s.close()
asyncio.run(run())"""
        subprocess.run(['/usr/bin/python3','-IB','-c',src,str(ROOT/'Sources'), str(self.root)], check=True,timeout=6)


class StreamTests(Config, unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.setup_config()
        self.app = guard.Application()
        self.app.route_pin = self.pin
        self.app.route_read_lock = asyncio.Lock()
        self.app.route_view = self.view
        self.app.firewall_ok = True
        self.app.audit_current = lambda: True
        g = self.app.gate = guard.Gate(guard.UPSTREAM_PORT,require_tun=True,require_vpn=True)
        self.g = g
        g.backend_current = self.app.backend_current
        g.update_tun(True,'utun2','test')
        g.update_vpn(dict(ok=True,reason='test'))
        self.app.vpn_context = ('utun2',self.route,None)
        g.healthy()
        self.sent = []
        async def echo(reader, writer):
            try:
                while data:=await reader.read(100):
                    self.sent.append(data)
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
        self.echo = await asyncio.start_server(echo,'127.0.0.1',0)
        self.addAsyncCleanup(self.echo.wait_closed)
        self.addCleanup(self.echo.close)
        self.other = self.echo.sockets[0].getsockname()[1]
        self.port = await g.start()
        self.addAsyncCleanup(g.close)
        g.before_connect = self.app.admit_route
        # Never connect to the real 7893 during tests.
        self.real_connect = asyncio.open_connection
        async def upstream(host, port):
            self.assertEqual((host, port), ('127.0.0.1',7893))
            return await self.real_connect('127.0.0.1',self.other)
        p = patch.object(guard.asyncio, 'open_connection', side_effect=upstream)
        self.open = p.start()
        self.addCleanup(p.stop)
        self.r,self.w = await self.client(self.port)
        self.ordinary = await self.client(self.other)
        await self.round_trip((self.r,self.w))

    async def client(self,port):
        r,w=await self.real_connect('127.0.0.1',port)
        self.addAsyncCleanup(w.wait_closed)
        self.addCleanup(w.close)
        return r,w

    async def round_trip(self,pair):
        r,w=pair
        w.write(b'alive')
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.readexactly(5),1),b'alive')

    async def test_new_route_cannot_send_before_new_exit_and_two_https_checks(self):
        self.nodes['switch']['now']='bb'
        await self.check_recovery()

    async def test_shared_pool_restore_rechecks_exit_even_when_original_route_returns(self):
        self.nodes['GLOBAL'].update(now='switch', all=['mine', 'switch', 'aa'])
        self.nodes['mine']['now'] = 'bb'
        await self.check_recovery(restore=True)

    async def check_recovery(self, restore=False):
        before=self.open.await_count
        r,w=await self.client(self.port)
        self.assertEqual(await asyncio.wait_for(r.read(1),1),b'')
        self.assertEqual(await asyncio.wait_for(self.r.read(1),1),b'')
        self.assertEqual(self.open.await_count,before)
        self.assertFalse(self.g.vpn_ok)
        self.assertFalse(self.g.permitted())
        await self.round_trip(self.ordinary)
        if restore:
            await self.app.recheck_pool()
            self.assertEqual(self.nodes['mine']['now'], 'switch')
            self.assertEqual(self.nodes['GLOBAL']['now'], 'switch')
            self.assertEqual(await self.app.checked_entry(), self.route)
            self.assertFalse(self.g.permitted())
            self.assertFalse(self.g.vpn_ok)
            self.assertIsNone(self.app.vpn_context)
            await self.round_trip(self.ordinary)
        self.app.vpn_context=('utun2',await self.app.checked_entry(),None)
        self.g.update_vpn(dict(ok=True,reason='test'))
        self.app.vpn_result=dict(ok=True)
        calls=[]
        async def success(*args,**kwargs):
            calls.append(self.g.permitted())
        with patch.object(self.app.health,'probe',side_effect=success),patch('guard.emit'):
            task=asyncio.create_task(self.app.monitor())
            try:
                for _ in range(90):
                    if self.g.permitted(): break
                    await asyncio.sleep(.01)
                self.assertEqual(calls,[False,False])
                self.assertTrue(self.g.permitted())
                await self.round_trip(await self.client(self.port))
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    async def test_switch_during_first_https_discards_success(self):
        async def switch(*args,**kwargs):
            self.nodes['switch']['now']='bb'
        with patch.object(self.app.health,'probe',side_effect=switch):
            self.assertIsNotNone(await self.app.probe_cycle(self.g.generation,15))
        self.assertFalse(self.g.vpn_ok)
        self.assertFalse(self.g.permitted())
        await self.round_trip(self.ordinary)

    async def test_transient_controller_timeout_and_bad_delay_alone_preserve_stream(self):
        self.nodes['aa']['extra'][URL]['alive']=False
        with patch('guard.clash_proxies',side_effect=[TimeoutError(),self.nodes]) as read:
            self.assertTrue(await self.app.admit_route())
            self.assertEqual(read.call_count,2)
        await self.round_trip((self.r,self.w))

    async def test_path_and_admission_waiters_share_only_the_next_fresh_snapshot(self):
        with patch.object(guard, 'inspect_entry', wraps=guard.inspect_entry) as query:
            results = await asyncio.gather(*(self.app.checked_entry() for _ in range(64)))
            self.assertEqual(results, [self.route] * 64)
            self.assertEqual(query.call_count, 1)
            self.nodes['switch']['now'] = 'bb'
            self.assertFalse(await self.app.admit_route())
            self.assertEqual(query.call_count, 2)
            self.assertFalse(self.g.permitted())

    async def test_controller_retry_uses_remaining_time_and_real_change_wins(self):
        observed = []
        def read():
            observed.append(guard.read_timeout(.35))
            if len(observed) == 1:
                raise TimeoutError()
            self.assertFalse(self.g.permitted())
            self.nodes['switch']['now'] = 'bb'
            return self.nodes
        with patch('guard.clash_proxies', side_effect=read):
            self.assertFalse(await self.app.admit_route())
        self.assertEqual(observed[0], .35)
        self.assertGreater(observed[1], .35)
        self.assertLessEqual(observed[1], guard.ENTRY_PROBE_TIMEOUT)
        self.assertFalse(self.g.ready)
        await self.round_trip(self.ordinary)

    async def test_manual_block_and_active_gate_forbid_maintenance(self):
        await self.app.recheck_pool()
        self.g.manual=True
        self.g.block('user')
        await self.app.recheck_pool()
        self.api.assert_not_called()
        self.assertTrue(self.g.manual)

    async def test_no_unblock_on_successful_delay_and_cooldown(self):
        self.g.block('failure')
        await self.app.recheck_pool()
        n=self.api.call_count
        self.assertGreater(n,0)
        self.assertFalse(self.g.permitted())
        self.assertFalse(self.g.vpn_current())
        await self.app.recheck_pool()
        self.assertEqual(self.api.call_count,n)
        await self.round_trip(self.ordinary)


    async def test_concurrent_admissions_share_one_read_but_later_calls_do_not(self):
        with patch.object(self.app, 'checked_entry', wraps=self.app.checked_entry) as query:
            verdicts = await asyncio.gather(*(self.app.admit_route() for _ in range(64)))
            self.assertTrue(all(verdicts))
            self.assertEqual(query.await_count, 1)
            self.nodes['switch']['now'] = 'bb'
            self.assertFalse(await self.app.admit_route())
            self.assertEqual(query.await_count, 2)
            self.assertFalse(self.g.permitted())
        await self.round_trip(self.ordinary)

    async def test_no_available_members_and_no_direct_escape(self):
        self.g.block('failed')
        def fail_all(core, method, path, payload=None, **kwargs):
            if path == '/configs':
                return dict(mode='global')
            if method == 'GET' and path.startswith('/proxies/'):
                raise TimeoutError
            self.fail(path)
        self.api.side_effect = fail_all
        await self.app.recheck_pool()
        self.assertIn('均未确认', self.app.route_note)
        self.assertFalse(self.g.ready)
        self.assertFalse(self.g.vpn_ok)
        self.assertEqual(self.nodes, NODES)
        await self.round_trip(self.ordinary)

    async def test_watch_revokes_live_stream_and_manual_block_never_restores(self):
        self.nodes['switch']['now']='bb'
        task = asyncio.create_task(self.app.watch_route())
        try:
            self.assertEqual(await asyncio.wait_for(self.r.read(1),1.8),b'')
            self.assertFalse(self.g.permitted())
            await self.round_trip(self.ordinary)
        finally:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)

    async def test_inactive_new_member_is_also_untrusted(self):
        self.nodes['switch']['all'].append('other')
        self.nodes['other'] = dict(type='Vless')
        self.assertFalse(await self.app.admit_route())
        self.assertFalse(self.g.vpn_ok)
        self.api.assert_not_called()
        await self.round_trip(self.ordinary)



class ControllerTests(unittest.IsolatedAsyncioTestCase):
    async def test_fixed_choice_after_reload_is_corrected_while_closed_only(self):
        await self.check_restore('aa')

    async def test_global_points_to_downstream_pool_after_reload(self):
        await self.check_restore('switch')

    async def check_restore(self, global_target):
        # Exercise real Unix HTTP and controller readback with no live config.
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp:
            path = Path(tmp, 'config.yaml')
            path.write_text(json.dumps(dict(listeners=ENTRY, proxies=[
                dict(type='vless',name=n,server=n+'.test',port=443) for n in ('aa','bb')])))
            sock = Path(tmp, 'test.sock')
            nodes = copy.deepcopy(NODES)
            nodes['GLOBAL'].update(now=global_target, all=['mine', 'switch', 'aa'])
            expected = copy.deepcopy(nodes)
            writes = []
            app = guard.Application()
            gate = app.gate = guard.Gate(7893,require_tun=True,require_vpn=True)
            gate.update_tun(True, 'utun2', 'test')
            app.route_read_lock = asyncio.Lock()
            app.audit_current = lambda: True
            async def serve(r,w):
                headers = (await r.readuntil(b'\r\n\r\n')).decode('ascii').split('\r\n')
                method, url, _ = headers[0].split()
                length = next((int(v.split(':',1)[1]) for v in headers if v.lower().startswith('content-length:')),0)
                data = await r.readexactly(length)
                value = {}
                if method=='GET' and url=='/configs':
                    value={'mode':'global'}
                elif method=='GET' and url=='/proxies':
                    value={'proxies':nodes}
                else:
                    writes.append((method,url,json.loads(data),gate.permitted(),app.rechecking))
                    nodes['mine']['now']=json.loads(data)['name']
                body=json.dumps(value).encode()
                w.write(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
                await w.drain()
                w.close()
                await w.wait_closed()

            async with await asyncio.start_unix_server(serve,str(sock)):
                with patch.object(guard,'CLASH_CONFIG',path), patch.object(guard,'clash_controller_path',return_value=sock), \
                        patch('guard.managed_mihomo.selected',return_value=False):
                    key, view=await asyncio.to_thread(guard.inspect_entry,enroll=True)
                    app.route_pin=view.pin
                    nodes['mine']['now']='bb'
                    self.assertIsInstance(await app.checked_entry(),guard.ProxyFailure)
                    self.assertFalse(gate.permitted())
                    await app.recheck_pool()
                    self.assertEqual(writes,[('PUT','/proxies/mine',{'name':'switch'},False,True)])
                    self.assertEqual(nodes, expected)
                    self.assertEqual(key,await app.checked_entry())
                    self.assertFalse(gate.permitted())
                    self.assertFalse(gate.vpn_ok)
                    self.assertIn('已恢复可信自动组',app.route_note)
