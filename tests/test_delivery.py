import asyncio
import hashlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import delivery
import guard
import handoff


class DeliveryTests(unittest.TestCase):
    def redirect(self, address):
        response = io.BytesIO()
        response.status = 302
        response.getheader = lambda *args: address
        return response

    def test_release_redirect_does_not_permit_direct_or_other_hosts(self):
        for target in ['http://release-assets.githubusercontent.com/github-production-release-asset/x',
                       'https://release-assets.githubusercontent.com.other/path',
                       'https://127.0.0.1/', 'https://github.com/next', 'https://example.com/']:
            with patch.object(delivery.http.client, 'HTTPSConnection') as client:
                client.return_value.getresponse.return_value = self.redirect(target)
                with self.assertRaises(delivery.UpdateError):
                    delivery.get(55065, 'github.com', '/asset', 1024, Mock(), redirect=True)
                self.assertEqual(client.call_args.args, ('127.0.0.1', 55065))
                client.return_value.set_tunnel.assert_called_once_with('github.com', 443)
                self.assertEqual(client.call_count, 1)

    def test_download_aborts_before_fetch_after_protection_failure(self):
        with patch.object(delivery.http.client, 'HTTPSConnection') as client:
            with self.assertRaises(delivery.UpdateError):
                delivery.get(55065, 'github.com', '/asset', 4096,
                             Mock(side_effect=delivery.UpdateError('blocked')))
            client.assert_not_called()

    def test_manifest_rejects_wrong_version_invalid_signature_and_invalid_archive(self):
        name = 'Clash-Monitor-1.0.0-macOS-arm64.zip'
        digest = hashlib.sha256(b'original').hexdigest()
        row = (digest + '  ' + name + '\n').encode()
        with self.assertRaises(delivery.UpdateError):
            delivery.verify_manifest(row, b'bad', name.replace('1.', '2.'))
        with self.assertRaises(delivery.UpdateError):
            delivery.verify_manifest(row, b'bad', name)
        with patch.object(delivery, 'get', side_effect=[row, b'sig', b'wrong']), \
             patch.object(delivery, 'verify_manifest', return_value=digest):
            with self.assertRaises(delivery.UpdateError):
                delivery.monitor(55065, '1.0.0', Mock(), None)

    def test_untrusted_installer_rejected_before_system_assessment(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(delivery.subprocess, 'run') as run:
            path = Path(temp) / 'Santa.pkg'
            path.write_bytes(b'invalid')
            with self.assertRaises(delivery.UpdateError):
                delivery.verify_santa(path)
            run.assert_not_called()

    def test_archive_rejects_outside_paths(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as out:
            out.writestr('Clash-Monitor-1.0.0-macOS-arm64/Clash Monitor.app/../../bad', 'bad')
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(delivery.UpdateError):
                handoff.unpack(data.getvalue(), '1.0.0', Path(tmp), Mock())


class CenterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.app = guard.Application()
        self.app.quit = asyncio.Event()
        self.app.audit_current = lambda: True
        self.app.santa_state = lambda: {'ok': True}
        self.app.gate = Mock(generation=2, connections=set())
        self.app.gate.permitted.return_value = True
        self.app.gate.server.sockets = [Mock()]
        self.app.gate.server.sockets[0].getsockname.return_value = ('127.0.0.1', 55065)
        self.app.alive = lambda _: False
        self.center = self.app.upgrades

    async def test_authorization_loss_and_generation_invalidates_download(self):
        for field in ('generation', 'santa', 'firewall', 'gate'):
            self.setUp()
            _, check = self.center.context()
            check()
            if field == 'generation':
                self.app.gate.generation += 1
            if field == 'santa':
                self.app.santa_state = lambda: {'ok': False}
            if field == 'firewall':
                self.app.audit_current = lambda: False
            if field == 'gate':
                self.app.gate.permitted.return_value = False
            with self.assertRaises(delivery.UpdateError):
                check()

    async def test_automatic_check_does_not_install_santa_or_update_when_disabled(self):
        self.app.release_checks.monitor = dict(phase='available', latest='9.9.9')
        self.app.release_checks.configure('24')
        self.center.baseline = {'test': b'OK'}
        self.app.console = Mock()
        with patch.object(self.center, 'start') as start, patch.object(handoff.resident, 'clients', {1}), \
                patch.object(delivery, 'santa_latest', return_value='2026.11'), \
                patch.object(delivery, 'santa_installed', return_value='2026.10'):
            self.center.tick()
            await self.center.santa_check
            self.assertEqual(self.center.santa['phase'], 'available')
            start.assert_not_called()
            self.center.automatic = True
            self.center.tick()
            start.assert_called_once_with('monitor-apply')

    async def test_live_sessions_prevent_santa_install(self):
        with patch.object(delivery, 'santa_installed', return_value='2026.10'), \
                patch.object(delivery, 'santa_package') as fetch:
            self.app.code_sessions = 1
            await self.center.run('santa-install')
            self.assertEqual(self.center.santa['phase'], 'failed')
            fetch.assert_not_called()

    async def test_already_current_santa_is_not_reinstalled(self):
        with patch.object(delivery, 'santa_installed', return_value=delivery.SANTA_PIN), \
                patch.object(delivery, 'santa_package') as fetch:
            await self.center.run('santa-install')
            fetch.assert_not_called()

    async def test_failed_worker_probe_refuses_a_dropped_chunk(self):
        async def broken(read, write):
            await write(b'b')
        with self.assertRaises(delivery.UpdateError):
            await handoff.probe(broken)
