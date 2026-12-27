import os
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import guard
import setup_checks as checks
import santa_policy


class ShortcutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.resources = self.home / 'Applications/Clash Monitor.app/Contents/Resources'
        self.resources.mkdir(parents=True)
        self.command = self.resources / 'Claude Code.command'
        self.command.touch(mode=0o755)
        self.entry = self.home / '.local/bin/claude-guard'

    def create(self):
        return checks.shortcut(self.home, self.resources, create=True)

    def test_idempotent_and_read_only(self):
        self.assertEqual(checks.shortcut(self.home, self.resources), 'missing')
        self.assertFalse((self.home / '.local').exists())
        self.assertEqual(self.create(), 'ok')
        identity = self.entry.lstat().st_ino
        self.assertEqual(self.entry.resolve(strict=True), self.command)
        self.assertEqual(self.create(), 'ok')
        self.assertEqual(self.entry.lstat().st_ino, identity)
        self.assertFalse((self.entry.parent / 'claude').exists())

    def test_keep_unknown_commands_and_links(self):
        self.entry.parent.mkdir(parents=True)
        self.entry.write_text('other launcher')
        self.assertEqual(self.create(), 'conflict')
        self.assertEqual(self.entry.read_text(), 'other launcher')
        self.entry.unlink()
        self.entry.symlink_to('different')
        self.assertEqual(self.create(), 'conflict')
        self.assertEqual(os.readlink(self.entry), 'different')

    def test_no_redirected_or_shared_directory(self):
        other = self.home / 'elsewhere'
        other.mkdir()
        local = self.home / '.local'
        local.symlink_to(other)
        self.assertEqual(self.create(), 'conflict')
        self.assertFalse((other / 'bin').exists())
        local.unlink()
        local.mkdir()
        local.chmod(0o777)
        self.assertEqual(self.create(), 'conflict')
        self.assertFalse((local / 'bin').exists())

    def test_nonstandard_install_and_non_executable_do_not_write(self):
        self.assertEqual(checks.shortcut(self.home, self.home, create=True), 'location')
        self.command.chmod(0o644)
        self.assertEqual(self.create(), 'invalid')
        self.assertFalse(self.entry.parent.exists())

    def test_components_require_both_matching_helpers_and_web_resources(self):
        web = self.resources / 'ChecksWeb'
        web.mkdir()
        for filename in ('index.html', 'checks.css', 'checks.js', 'targets.json'):
            (web / filename).touch()
        info = dict(CFBundleShortVersionString='1.0', CFBundleVersion='1')
        for name, identifier, binary in (
            ('Clash Monitor', 'local.clashforclaude.app', 'cfc-checks'),
            ('Clash Monitor Checks', 'local.clashforclaude.checks', 'ClashForClaudeChecks'),
            ('Claude Gateway', 'local.clashforclaude.claude-entry', 'ClaudeGateway'),
        ):
            contents = self.home / 'Applications' / (name + '.app') / 'Contents'
            (contents / 'MacOS').mkdir(parents=True)
            (contents / 'MacOS' / binary).touch(mode=0o755)
            path = contents / 'Info.plist'
            path.write_bytes(plistlib.dumps(dict(info, CFBundleIdentifier=identifier, CFBundleExecutable=binary)))
        self.assertTrue(checks.components(self.resources))
        saved = path.read_bytes()
        path.write_bytes(plistlib.dumps(dict(plistlib.loads(saved), CFBundleVersion='2')))
        self.assertFalse(checks.components(self.resources))
        path.write_bytes(saved)
        (web / 'targets.json').unlink()
        self.assertFalse(checks.components(self.resources))


class ServiceTests(unittest.TestCase):
    active = '*\t*\tZMCG7MLDV9\tcom.northpolesec.santa.daemon (1/2)\tSanta\t[activated enabled]'
    pending = '\t\tZMCG7MLDV9\tcom.northpolesec.santa.daemon (1/2)\tSanta\t[activated waiting for user]'
    status = {'rule_types': {'binary_rules': 0, 'cdhash_rules': 0}}

    def test_exact_extension_identity_and_multiple_versions(self):
        for unexpected in ['ZMCG7MLDV8', 'santa.netd', 'santa.daemon.fake']:
            row = self.active.replace('ZMCG7MLDV9', unexpected) if unexpected.startswith('Z') else self.active.replace('santa.daemon', unexpected)
            self.assertEqual(checks.extension_state(row), 'unknown')
        self.assertEqual(checks.extension_state(self.pending), 'pending')
        self.assertEqual(checks.extension_state(self.pending + '\n' + self.active), 'enabled')

    def probe(self, row, result):
        with patch.object(santa_policy, 'CTL') as tool, patch.object(santa_policy, 'validate_tool'), \
             patch.object(checks.subprocess, 'run', return_value=SimpleNamespace(stdout=row, returncode=0)), \
             patch.object(santa_policy, 'status', side_effect=[result]):
            tool.is_file.return_value = True
            return checks.santa()

    def test_pending_extension_and_daemon_unavailable_are_distinct(self):
        self.assertEqual(self.probe(self.pending, self.status), 'extension')
        self.assertEqual(self.probe(self.active, ValueError()), 'service')
        self.assertEqual(self.probe('', subprocess.TimeoutExpired('status', 8)), 'unknown')
        self.assertEqual(self.probe(self.active, self.status), 'ready')

    def test_conflict_must_not_trigger_repair(self):
        self.assertEqual(self.probe(self.active, santa_policy.PolicyConflict()), 'conflict')
        result = {'rule_types': {'binary_rules': 1, 'cdhash_rules': 0}}
        self.assertEqual(self.probe(self.active, result), 'conflict')

    def test_missing_and_untrusted_never_execute_santa(self):
        with patch.object(santa_policy, 'CTL') as tool, patch.object(santa_policy, 'status') as status:
            tool.is_file.return_value = False
            self.assertEqual(checks.santa(), 'missing')
            tool.is_file.return_value = True
            with patch.object(santa_policy, 'validate_tool', side_effect=ValueError()):
                self.assertEqual(checks.santa(), 'untrusted')
            status.assert_not_called()

    def test_endpoint_is_local_and_only_after_route_validation(self):
        core = Mock(UPSTREAM_PORT=7893)
        core.managed_mihomo.PORT = 17893
        reply = core.UnixController.return_value.getresponse.return_value
        reply.status = 200
        reply.read.return_value = b'{}'
        with patch.object(checks.socket, 'socket') as connection:
            sock = connection.return_value.__enter__.return_value
            core.inspect_entry.side_effect = ValueError('DIRECT')
            self.assertEqual(checks.proxy(core, False), 'route')
            core.inspect_entry.side_effect = PermissionError()
            self.assertEqual(checks.proxy(core, False), 'config')
            connection.assert_not_called()
            core.inspect_entry.side_effect = None
            self.assertEqual(checks.proxy(core, False), 'ok')
            sock.connect.assert_called_once_with(('127.0.0.1', 7893))
            sock.connect.side_effect = socket.timeout()
            self.assertEqual(checks.proxy(core, True), 'listener')
            sock.connect.assert_called_with(('127.0.0.1', 17893))
            reply.status = 503
            self.assertEqual(checks.proxy(core, False), 'controller')


class WizardGatewayTests(unittest.IsolatedAsyncioTestCase):
    async def test_refresh_does_not_reconfigure_or_touch_existing_sessions(self):
        app = guard.Application()
        app.gate = Mock(manual=True, ready=False, generation=77)
        app.privileged = Mock(side_effect=AssertionError('unexpected authorization'))
        with patch.object(guard, 'emit') as emit, patch.object(checks, 'inspect', return_value={'cli': 'ok'}) as probe:
            await app.inspect_setup()
            await app.inspect_setup()
            self.assertEqual([call.kwargs['configure'] for call in probe.call_args_list], [True, False])
            emit.assert_called_with('setup', report={'cli': 'ok'})
        app.privileged.assert_not_called()
        self.assertEqual(app.gate.mock_calls, [])
        self.assertEqual((app.gate.generation, app.gate.manual), (77, True))

    async def test_unavailable_diagnostics_are_not_a_gateway_failure(self):
        app = guard.Application()
        with patch.object(guard, 'emit') as emit, patch.object(checks, 'inspect', side_effect=OSError('private data')):
            await app.inspect_setup()
            emit.assert_called_once_with('setup', report=None)
