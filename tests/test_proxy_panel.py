import asyncio
import json
import os
import pathlib
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
import proxy_panel
from guard import Application, Gate, PANEL_SOCKET_NAME


class ProxyPanelTests(unittest.TestCase):
    def setUp(self):
        self.proxies = {
            '代理 入口': {'type': 'Selector', 'all': ['节点一', '节点二'], 'now': '节点一'},
            '节点一': {'type': 'Vless', 'history': [{'delay': 120}], 'secret': 'ignored'},
            '节点二': {'type': 'Trojan', 'history': []},
            'DIRECT': {'type': 'Direct'},
        }
        self.listeners = [{'type': 'mixed', 'listen': '127.0.0.1', 'port': 7893, 'proxy': '代理 入口'}]

    def test_view_contains_only_panel_fields(self):
        group, = proxy_panel.groups_view(self.proxies)
        self.assertEqual(group['current'], '节点一')
        self.assertTrue(group['selectable'])
        self.assertEqual(group['nodes'][0], {'name': '节点一', 'type': 'Vless', 'delay': 120})
        self.assertNotIn('secret', json.dumps(group))

    def test_selection_uses_only_fixed_clash_endpoint(self):
        with patch('proxy_panel.entry_listeners', return_value=self.listeners), \
             patch('proxy_panel.clash_controller_path', return_value='/tmp/test-mihomo.sock'), \
             patch('proxy_panel.UnixController') as controller:
            conn = controller.return_value
            conn.getresponse.return_value = SimpleNamespace(status=204)
            proxy_panel.pick_node(self.proxies, '代理 入口', '节点二')
            method, path, body, headers = conn.request.call_args.args
        self.assertEqual((method, path), ('PUT', '/proxies/%E4%BB%A3%E7%90%86%20%E5%85%A5%E5%8F%A3'))
        self.assertEqual(json.loads(body), {'name': '节点二'})
        self.assertEqual(headers['Content-Type'], 'application/json')

    def test_unsafe_selection_does_not_touch_clash(self):
        self.proxies['代理 入口']['all'].append('DIRECT')
        with patch('proxy_panel.entry_listeners', return_value=self.listeners), \
             patch('proxy_panel.UnixController') as controller:
            with self.assertRaises(ValueError):
                proxy_panel.pick_node(self.proxies, '代理 入口', 'DIRECT')
            controller.assert_not_called()
        self.assertEqual(self.proxies['代理 入口']['now'], '节点一')

    def test_registration_pins_once_and_preserves_other_preferences(self):
        source = pathlib.Path(proxy_panel.__file__).parent / 'ProxyPanel'
        with tempfile.TemporaryDirectory() as directory:
            profile = pathlib.Path(directory)
            preference_file = profile / 'Default/Preferences'
            proxy_panel.write_json(preference_file, {'settings': {'key': 'value'}})
            with patch('proxy_panel.extension_path', return_value=source):
                proxy_panel.configure_panel(None, profile)
                extension = proxy_panel.extension_id(source)
                data = json.loads(preference_file.read_text())
                self.assertEqual(data['extensions']['pinned_extensions'], [extension])
                self.assertEqual(data['settings'], {'key': 'value'})
                native = profile / 'NativeMessagingHosts' / (proxy_panel.HOST + '.json')
                self.assertEqual(json.loads(native.read_text())['allowed_origins'],
                                 [f'chrome-extension://{extension}/'])
                data['extensions']['pinned_extensions'] = []
                proxy_panel.write_json(preference_file, data)
                proxy_panel.configure_panel(None, profile)
                self.assertEqual(json.loads(preference_file.read_text()), data)


class GatewayPanelTests(unittest.IsolatedAsyncioTestCase):
    async def test_unix_control_uses_gate_and_rejects_wrong_group(self):
        with tempfile.TemporaryDirectory(prefix='panel-', dir='/tmp') as directory:
            support = pathlib.Path(directory)
            with patch('guard.SUPPORT', support), patch('proxy_panel.SUPPORT', support):
                app = Application()
                app.gate = Gate(7893)
                app.gate.healthy()
                app.firewall_ok = True
                app.identity = os.getgid() + 1
                await app.start_panel()
                try:
                    self.assertTrue((support / PANEL_SOCKET_NAME).exists())
                    rejected = await asyncio.to_thread(proxy_panel.gateway_control, 'block')
                    self.assertFalse(rejected['ok'])
                    self.assertTrue(app.gate.permitted())
                    app.identity = os.getgid()
                    (support / 'gateway.log').write_text('测试：网关状态\n')
                    status = await asyncio.to_thread(proxy_panel.gateway_control, 'status')
                    self.assertTrue(status['ready'])
                    self.assertEqual(status['log'], ['测试：网关状态'])
                    blocked = await asyncio.to_thread(proxy_panel.gateway_control, 'block')
                    self.assertTrue(blocked['manual'])
                    self.assertFalse(blocked['ready'])
                    pending = await asyncio.to_thread(proxy_panel.gateway_control, 'resume')
                    self.assertFalse(pending['manual'])
                    self.assertFalse(pending['ready'])
                finally:
                    await app.close_panel()
                self.assertFalse((support / PANEL_SOCKET_NAME).exists())
