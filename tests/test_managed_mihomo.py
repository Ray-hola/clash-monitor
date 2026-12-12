import json
import os
import pathlib
import select
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'Sources'))
import managed_mihomo as core
import firewall_watch
from guard import Application, Gate, clash_controller_path


def profile():
    return {
        'listeners': [{'port': 7893, 'listen': '127.0.0.1', 'proxy': 'Browser'}],
        'proxies': [{'name': 'one', 'type': 'vless', 'server': '127.0.0.1', 'port': 54321, 'uuid': 'test'},
                    {'name': 'two', 'type': 'vless', 'server': '127.0.0.1', 'port': 54322, 'uuid': 'test'}],
        'proxy-groups': [{'name': 'Browser', 'type': 'select', 'proxies': ['one', 'two']}],
        'rules': ['MATCH,DIRECT'],
    }


class ProfileTests(unittest.TestCase):
    def test_config_reuses_nodes_and_pins_scoped_global_proxy(self):
        source = profile()
        source.update({'external-controller': '0.0.0.0:9090', 'allow-lan': True,
                       'tun': {'enable': False}, 'dns': {'listen': '0.0.0.0:53'}})
        config = core.normalize(source, {'Browser': 'two'})
        self.assertNotIn('external-controller', config)
        self.assertFalse(config['allow-lan'])
        self.assertEqual(config['mode'], 'global')
        self.assertFalse(config['tun']['enable'])
        self.assertFalse(config['tun']['auto-route'])
        self.assertEqual(config['rules'], source['rules'])
        self.assertEqual(config['proxy-groups'][0]['proxies'], ['two', 'one'])
        self.assertEqual(config['listeners'][0]['proxy'], 'Browser')
        self.assertEqual(config['listeners'][0]['port'], 17893)
        self.assertFalse(config['listeners'][0]['udp'])
        self.assertNotIn('listen', config['dns'])
        self.assertEqual(config['dns']['nameserver'], ['https://1.1.1.1/dns-query#GLOBAL'])

    def test_rejects_unmanaged_providers(self):
        with self.assertRaises(ValueError):
            core.normalize(dict(profile(), **{'proxy-providers': {'remote': {'type': 'http'}}}))

    def test_managed_mode_does_not_fall_back_to_verge(self):
        with patch('managed_mihomo.selected', return_value=True), patch('managed_mihomo.runtime', return_value=pathlib.Path('/tmp/missing-managed')):
            self.assertEqual(clash_controller_path(), pathlib.Path('/tmp/missing-managed/control.sock'))

    def test_replaced_core_invalidates_old_gateway_health(self):
        app = Application()
        app.managed_epoch = 'first'
        app.gate = Gate(7893)
        app.gate.backend_current = app.backend_current
        app.gate.healthy()
        self.assertFalse(app.gate.permitted(), 'core identity alone does not prove PF integrity')
        app.audit_sample(dict(ok=True, checked=firewall_watch.now(), count=0))
        with patch('managed_mihomo.selected', return_value=True), patch('managed_mihomo.generation', return_value='first') as generation:
            self.assertTrue(app.gate.permitted())
            generation.return_value = 'second'
            self.assertFalse(app.gate.permitted())

    def test_stale_supervisor_generation_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            marker = root / 'generation'
            core.publish_generation(marker, 'first')
            with patch('managed_mihomo.runtime', return_value=root):
                self.assertEqual(core.generation(), 'first')
                now = time.time() - 5
                os.utime(marker, (now, now))
                self.assertIsNone(core.generation())


class BrokerTests(unittest.TestCase):
    def test_denied_put_with_separate_headers_and_body_gets_a_response(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            path = pathlib.Path(directory) / 'controller.sock'
            with socketserver.ThreadingUnixStreamServer(str(path), core.Broker) as server:
                thread = threading.Thread(target=server.handle_request, daemon=True)
                thread.start()
                conn = core.CoreConnection(path)
                try:
                    conn.putrequest('PUT', '/configs')
                    conn.putheader('Content-Length', '2')
                    conn.endheaders()
                    # HTTPConnection may send the body in a later write.
                    readable, _, _ = select.select([conn.sock], [], [], 0.05)
                    self.assertFalse(readable, 'broker replied before reading a bounded body')
                    conn.send(b'{}')
                    with conn.getresponse() as response:
                        self.assertEqual(response.status, 403)
                        response.read()
                finally:
                    conn.close()
                    thread.join(2)

    def test_allows_only_expected_reads_and_selector_members(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as directory:
            path = pathlib.Path(directory) / 'controller.sock'
            with socketserver.ThreadingUnixStreamServer(str(path), core.Broker) as server:
                server.selectors = {'Browser': ['one']}
                server.marker = pathlib.Path(directory) / 'generation'
                server.marker.write_text('old')
                server.route_lock = threading.Lock()
                with patch.object(core.Broker, 'forward', autospec=True) as relay:
                    relay.side_effect = lambda handler, *_args: handler.send_error(418)
                    thread = threading.Thread(target=server.serve_forever, daemon=True)
                    thread.start()
                    try:
                        for method, endpoint, body, expected in (
                            ('GET', '/configs', None, 418),
                            ('GET', '/version', None, 403),
                            ('PUT', '/configs', '{}', 403),
                            ('PUT', '/proxies/Browser', json.dumps({'name': 'one'}), 418),
                            ('PUT', '/proxies/Browser', json.dumps({'name': 'DIRECT'}), 403),
                        ):
                            conn = core.CoreConnection(path)
                            try:
                                conn.request(method, endpoint, body)
                                response = conn.getresponse()
                                response.read()
                                self.assertEqual(response.status, expected)
                            finally:
                                conn.close()
                    finally:
                        server.shutdown()
                        thread.join(2)
                    self.assertEqual(relay.call_count, 2)
                    self.assertFalse(server.marker.exists())
