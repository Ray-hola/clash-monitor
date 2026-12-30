import asyncio
import io
import os
from pathlib import Path
import plistlib
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import desktop_update as update
import claude_runtime as runtime
import firewall
import guard


def release(version='9.1.0'):
    return f'/releases/darwin/universal/{version}/Claude-' + 'a' * 40 + '.zip'


def plist(version):
    return plistlib.dumps(dict(CFBundleIdentifier=runtime.DESKTOP, CFBundleExecutable='Claude',
                               CFBundleShortVersionString=version))


def package(version='9.1.0', extra=None):
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as z:
        z.writestr('Claude.app/Contents/Info.plist', plist(version))
        exe = zipfile.ZipInfo(str(runtime.MAIN))
        exe.external_attr = 0o100755 << 16
        z.writestr(exe, b'fixture')
        if extra:
            z.writestr(*extra)
    return data.getvalue()


class Response(io.BytesIO):
    def __init__(self, data, status=200, location=''):
        super().__init__(data)
        self.status, self.length, self.location, self.chunked = status, len(data), location, False

    def getheader(self, key, default=None):
        return self.location if key == 'Location' else default


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/private/tmp')
        self.addCleanup(tmp.cleanup)
        self.support = Path(tmp.name)
        self.root = update.storage(self.support)
        self.installed = self.support / 'Claude.app'
        (self.installed / 'Contents').mkdir(parents=True)
        (self.installed / 'Contents/Info.plist').write_bytes(plist('3.9.2'))
        self.mirror = self.support / 'protected'
        self.mirror.mkdir()
        self.updater = update.Updater()
        self.lipo = patch('desktop_update.subprocess.run', return_value=Mock(returncode=0))
        self.commands = self.lipo.start()
        self.addCleanup(self.lipo.stop)

    def run_update(self, data, approved='9.1.0', check=lambda: None):
        with patch.object(update, 'latest', return_value=('9.1.0', release())), \
             patch.object(update, 'request', return_value=Response(data)):
            self.updater.run(self.support, self.installed, 55065, approved, check)
        return self.updater.state['phase']

    def test_fixed_tls_tunnel_and_no_redirect_following(self):
        for url in ('http://downloads.claude.ai' + release(), 'https://downloads.claude.ai.evil.invalid' + release(),
                    'https://user@downloads.claude.ai' + release(), 'https://downloads.claude.ai' + release() + '?key=x'):
            with patch.object(update, 'request', return_value=Response(b'', 307, url)), \
                 self.assertRaises(update.UpdateError):
                update.latest(55065)
        with patch.object(update.http.client, 'HTTPSConnection') as client:
            c = client.return_value
            c.getresponse.return_value = Response(b'', 307, 'https://downloads.claude.ai' + release())
            self.assertEqual(update.latest(55065), ('9.1.0', release()))
            self.assertEqual(client.call_args.args, ('127.0.0.1', 55065))
            c.set_tunnel.assert_called_once_with('api.anthropic.com', 443)
            for port in (0, 7893, 17893, -1, True):
                with self.assertRaises(update.UpdateError):
                    update.latest(port)
            self.assertEqual(client.call_count, 1)

    def test_check_does_not_download_or_apply_changed_offer(self):
        for approved in (None, '9.0.0'):
            with patch.object(update, 'fetch') as fetch:
                self.assertEqual(self.run_update(b'', approved), 'available')
                fetch.assert_not_called()
        self.assertFalse((self.root / 'current').exists())

    def test_no_downgrade_or_replacement_of_installed_app(self):
        (self.installed / 'Contents/Info.plist').write_bytes(plist('10.0.1'))
        with patch.object(update, 'fetch') as fetch:
            self.assertEqual(self.run_update(package()), 'current')
            fetch.assert_not_called()

    def test_signed_package_rechecked_at_launch_and_only_archive_retained(self):
        with patch.object(runtime, 'verify_desktop') as verify:
            self.assertEqual(self.run_update(package()), 'prepared')
            self.assertFalse(list(self.root.rglob('*.app')))
            with update.source(self.installed, self.mirror, self.support) as selected:
                self.assertEqual(update.version(selected), '9.1.0')
            self.assertEqual(verify.call_count, 2)
            self.assertFalse(selected.exists())
            self.assertEqual(update.version(self.installed), '3.9.2')
            self.assertEqual(list(self.mirror.iterdir()), [])
            self.assertEqual((self.root / 'current/Claude.zip').stat().st_mode & 0o777, 0o600)

    def test_native_does_not_reinstall_or_download_even_with_pending_archive(self):
        info = self.mirror / 'Claude.app/Contents/Info.plist'
        info.parent.mkdir(parents=True)
        info.write_bytes(plist('9.1.0'))
        with patch.object(runtime, 'verify_desktop') as verify:
            self.offer('9.0.0')
            self.offer('9.2.0')
            with patch.object(update, 'unpack') as unpack, patch.object(update, 'latest') as latest, \
                    patch.object(update, 'fetch') as fetch:
                with update.native_source(None, self.mirror, self.support) as app:
                    self.assertEqual(app, self.mirror / 'Claude.app')
                verify.assert_called_with(self.mirror / runtime.MAIN)
                updater = update.Updater(native=True)
                updater.verified_version = '9.1.0'
                updater.run(self.support, None, 55065, '9.2.0', Mock())
                self.assertEqual(updater.state['phase'], 'native')
                self.assertEqual(updater.state['original'], '9.1.0')
                with self.assertRaises(update.UpdateError):
                    updater.start(None, self.support, None, True)
                verify.side_effect = ValueError('invalid signature')
                with self.assertRaises(ValueError), update.native_source(None, self.mirror, self.support):
                    self.fail('invalid signature accepted')
                verify.side_effect = None
                info.write_bytes(plist('8.1.0'))
                with self.assertRaises(update.UpdateError), update.native_source(None, self.mirror, self.support):
                    self.fail('downgraded runtime selected')
                with self.assertRaises(update.UpdateError), update.native_source(None, self.mirror / 'absent', self.support):
                    self.fail('missing runtime silently restored')
                latest.assert_not_called()
                fetch.assert_not_called()
                unpack.assert_not_called()

    def test_invalid_signature_and_changed_version_cannot_publish(self):
        with patch.object(runtime, 'verify_desktop', side_effect=ValueError('bad signature')):
            self.assertEqual(self.run_update(package()), 'failed')
            self.assertIn('签名', self.updater.state['detail'])
        self.assertEqual(self.run_update(package('8.0.1')), 'failed')
        self.assertFalse((self.root / 'current').exists())

    def test_mac_assessment_and_architecture_must_pass(self):
        for rejected in ('/usr/bin/lipo', '/usr/sbin/spctl'):
            def result(args, **kwargs):
                if args[0] == '/usr/bin/lipo':
                    self.assertEqual(args[2:], ['-verify_arch', 'arm64'])
                return Mock(returncode=int(args[0] == rejected))
            self.commands.side_effect = result
            with patch.object(runtime, 'verify_desktop'):
                self.assertEqual(self.run_update(package()), 'failed')
                self.assertIn('芯片' if 'lipo' in rejected else '安全评估', self.updater.state['detail'])
                self.assertFalse((self.root / 'current').exists())

    def test_newer_signed_runtime_is_not_downgraded_on_relaunch(self):
        info = self.mirror / 'Claude.app/Contents/Info.plist'
        info.parent.mkdir(parents=True)
        info.write_bytes(plist('10.0.0'))
        with patch.object(runtime, 'verify_desktop') as check:
            self.assertEqual(self.run_update(package()), 'prepared')
            with update.source(self.installed, self.mirror, self.support) as selected:
                self.assertEqual(selected, self.mirror / 'Claude.app')
            check.assert_called_with(self.mirror / runtime.MAIN)
            check.side_effect = ValueError('bad signature')
            with self.assertRaises(ValueError), update.source(self.installed, self.mirror, self.support):
                self.fail('unverified app selected')

    def test_redownload_repairs_only_managed_cache_files(self):
        with patch.object(runtime, 'verify_desktop'):
            self.assertEqual(self.run_update(package()), 'prepared')
            current = self.root / 'current'
            (current / 'release.json').write_text('corrupted')
            with self.assertRaises(update.UpdateError):
                update.receipt(self.root)
            self.assertEqual(self.run_update(package(), None), 'available')
            self.assertEqual(self.run_update(package()), 'prepared')
            self.assertEqual(update.receipt(self.root)['version'], '9.1.0')
            (current / 'unknown').write_bytes(b'keep')
            self.assertEqual(self.run_update(package()), 'failed')
            self.assertEqual((current / 'unknown').read_bytes(), b'keep')

    def test_unsafe_zip_paths_and_links_are_rejected(self):
        symlink = zipfile.ZipInfo('Claude.app/Contents/link')
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        for extra in [('Claude.app/../../outside', 'x'), ('other.app/file', 'x'),
                      (symlink, '/bin/ps'), (symlink, '../../outside')]:
            with patch.object(runtime, 'verify_desktop') as verify:
                self.assertEqual(self.run_update(package(extra=extra)), 'failed')
                verify.assert_not_called()
                self.assertFalse((self.root / 'outside').exists())

    def test_corrupted_cache_cannot_run_or_replace_original(self):
        with patch.object(runtime, 'verify_desktop'):
            self.assertEqual(self.run_update(package()), 'prepared')
        (self.root / 'current/Claude.zip').write_bytes(b'bad')
        with self.assertRaises(update.UpdateError), update.source(self.installed, self.mirror, self.support):
            self.fail('corrupt package selected')
        self.assertEqual(update.version(self.installed), '3.9.2')

    def test_lease_loss_at_publish_keeps_previous_release(self):
        with patch.object(runtime, 'verify_desktop'):
            self.assertEqual(self.run_update(package()), 'prepared')
            old = update.receipt(self.root)
            with tempfile.TemporaryDirectory(dir=self.root) as d:
                stage = Path(d)
                (stage / 'Claude.zip').write_bytes(package('9.2.0'))
                def check():
                    if (stage / 'release.json').exists():
                        raise update.UpdateError('gate revoked')
                with self.assertRaisesRegex(update.UpdateError, 'revoked'):
                    update.publish(stage, '9.2.0', check)
            self.assertEqual(update.receipt(self.root), old)

    def offer(self, version):
        with tempfile.TemporaryDirectory(dir=self.root) as d:
            stage = Path(d)
            (stage / 'Claude.zip').write_bytes(package(version))
            update.publish(stage, version, lambda: None)

    def test_managed_source_needs_no_system_install_and_rejects_missing_santa(self):
        with patch.object(runtime, 'verify_desktop'):
            self.offer('9.1.0')
            with update.source(None, self.mirror, self.support) as app:
                self.assertEqual(update.version(app), '9.1.0')
        with patch.object(guard, 'SUPPORT', self.support), patch.object(guard.santa_policy, 'configured', return_value=True):
            self.assertIsNone(guard.claude_binary())
        with patch.object(guard, 'SUPPORT', self.support), patch.object(guard.santa_policy, 'configured', return_value=False):
            with self.assertRaisesRegex(ValueError, 'Santa'):
                guard.claude_binary()
        with patch.object(update, 'latest', return_value=('9.1.0', release())):
            self.updater.run(self.support, None, 55065, None, lambda: None)
        self.assertEqual(self.updater.state['phase'], 'current')
        self.assertEqual(self.updater.state['original'], '9.1.0')

    def test_rotates_only_on_healthy_matching_pid_version_and_keeps_one_backup(self):
        with patch.object(runtime, 'verify_desktop'):
            self.offer('9.0.0')
            self.offer('9.1.0')
            self.assertFalse(update.confirm(self.support, '9.0.0', Mock()))
            with self.assertRaises(ValueError):
                update.confirm(self.support, '9.1.0', Mock(side_effect=ValueError('blocked')))
            self.assertEqual(update.receipt(self.root)['version'], '9.0.0')
            self.assertIsNone(update.receipt(self.root, 'previous'))
            self.assertTrue(update.confirm(self.support, '9.1.0', Mock()))
            self.offer('9.2.0')
            self.offer('9.3.0')
            self.assertEqual(update.receipt(self.root, 'previous')['version'], '9.0.0')
            self.assertTrue(update.confirm(self.support, '9.3.0', Mock()))
            self.assertEqual(update.receipt(self.root)['version'], '9.3.0')
            self.assertEqual(update.receipt(self.root, 'previous')['version'], '9.1.0')
            self.assertEqual({p.name for p in self.root.iterdir()}, {'current', 'previous'})
            self.assertFalse(update.confirm(self.support, '9.3.0', Mock()))

    def test_bad_archive_or_failed_swap_preserves_known_good_versions(self):
        with patch.object(runtime, 'verify_desktop'):
            self.offer('9.0.0')
            self.offer('9.1.0')
            update.confirm(self.support, '9.1.0', Mock())
            self.offer('9.2.0')
            with patch.object(update, 'replace_slot', side_effect=OSError('busy')), self.assertRaises(OSError):
                update.confirm(self.support, '9.2.0', Mock())
            (self.root / 'pending/Claude.zip').write_bytes(b'bad')
            with self.assertRaises(update.UpdateError):
                update.confirm(self.support, '9.2.0', Mock())
            self.assertEqual(update.receipt(self.root)['version'], '9.1.0')
            self.assertEqual(update.receipt(self.root, 'previous')['version'], '9.0.0')

    def test_version_status_requires_eof_and_rejects_exec_failure(self):
        for line in (b'desktop=1.2.3\n', b'desktop=1.2.3\nexec failed', b'', b'desktop=bad\n'):
            read, write = os.pipe()
            os.write(write, line)
            os.close(write)
            try:
                if line == b'desktop=1.2.3\n':
                    self.assertEqual(firewall.exec_status(read, 'claude'), '1.2.3')
                else:
                    with self.assertRaises(RuntimeError):
                        firewall.exec_status(read, 'claude')
            finally:
                os.close(read)

    def test_download_error_retries_once_and_leaves_nothing(self):
        with patch.object(update, 'latest', return_value=('9.1.0', release())), \
             patch.object(update, 'request', side_effect=TimeoutError()) as fetch:
            self.updater.run(self.support, self.installed, 55065, '9.1.0', lambda: None)
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(self.updater.state['phase'], 'failed')
            self.assertEqual(list(self.root.iterdir()), [])

    def test_resume_only_accepts_same_content_range_and_strong_etag(self):
        for tag in ('"old"', '"new"'):
            start = Response(b'first')
            start.length = 11
            start.getheader = {'ETag': '"old"'}.get
            rest = Response(b'second', 206)
            rest.getheader = {'ETag': tag, 'Content-Range': 'bytes 5-10/11'}.get
            archive = self.root / tag
            with patch.object(update, 'request', side_effect=[start, rest]) as request:
                args = (55065, release(), archive, Mock(), Mock(), Mock())
                if tag == '"old"':
                    update.fetch(*args)
                    self.assertEqual(archive.read_bytes(), b'firstsecond')
                else:
                    with self.assertRaisesRegex(update.UpdateError, '续传'):
                        update.fetch(*args)
                self.assertEqual(request.call_args.args[-2:], (5, '"old"'))


class AdmissionTests(unittest.IsolatedAsyncioTestCase):
    async def test_offline_changed_path_or_missing_policy_never_fetches(self):
        for failure in ('offline', 'generation', 'santa', 'audit', 'cancel'):
            app = Mock()
            app.gate.server.sockets = [Mock()]
            app.gate.server.sockets[0].getsockname.return_value = ('127.0.0.1', 55221)
            app.gate.generation = 1
            app.gate.permitted.return_value = failure != 'offline'
            app.santa_state.return_value = dict(ok=failure != 'santa')
            app.audit_current.return_value = failure != 'audit'
            updater = update.Updater()
            with patch.object(update, 'latest') as latest:
                updater.start(app, None, None, False)
                if failure == 'cancel':
                    updater.cancelled = True
                if failure == 'generation':
                    app.gate.generation = 2
                await updater.task
                self.assertEqual(updater.state['phase'], 'failed')
                latest.assert_not_called()
