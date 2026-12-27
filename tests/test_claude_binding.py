import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'Sources'
sys.path.insert(0, str(SOURCE))
import claude_cli
import guard
from claude_binding import Binding


class BindingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(dir='/tmp'))).resolve()
        support = home / 'state'
        for module in (guard, claude_cli):
            stack.enter_context(patch.object(module, 'HOME', home))
            stack.enter_context(patch.object(module, 'SUPPORT', support))
        self.b = Binding(home, support)
        self.managed, self.local = self.b.links
        for path in (self.b.command, self.b.native):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch(mode=0o755)
        for link, target in self.b.links.items():
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
        self.originals = self.read_links()
        self.installed = str(self.b.command.with_name('guard.py'))

    def read_links(self):
        return [os.readlink(p) for p in self.b.links]

    def test_npm_bin_also_protected_without_recursion_and_restored(self):
        self.b.native.unlink()
        self.b.native.symlink_to(self.b.npm_target)
        self.b.package.parent.mkdir(parents=True)
        self.b.package.write_bytes(b'original')
        self.b.schedule()
        self.b.apply()
        self.assertEqual(os.readlink(self.b.native), str(self.b.command))
        self.assertEqual(list(claude_cli.candidates('')), [self.b.package])
        self.assertEqual(self.b.package.read_bytes(), b'original')
        self.b.apply(restoring=True)
        self.assertEqual(os.readlink(self.b.native), str(self.b.npm_target))
        self.assertEqual(self.local.resolve(), self.b.package)

    def test_custom_path_requires_absolute_signed_file_without_fallback(self):
        for args in (['--cm-executable'], ['--cm-executable', '../claude'],
                     ['--cm-executable', '/bin/sh'], ['--cm-executable', '/missing/claude']):
            with self.subTest(args=args), self.assertRaises(claude_cli.Refused):
                claude_cli.select_command('/usr/bin', args)
        with patch.object(claude_cli, 'executable', return_value='verified') as checked:
            binary, rest = claude_cli.select_command('/tmp', ['--cm-executable', '/tmp/tool', '--version'])
            checked.assert_called_once_with('', source=Path('/tmp/tool'))
            self.assertEqual((binary, rest), ('verified', ['--version']))

    def test_pending_is_opt_in_and_launch_is_reversible(self):
        app = guard.Application()
        with patch.object(guard, '__file__', self.installed):
            app.connect_local_code()
            self.assertEqual(self.originals, self.read_links())
            self.b.schedule()
            self.b.schedule()
            self.assertEqual(self.originals, self.read_links())
            self.assertEqual(self.b.record.stat().st_mode & 0o777, 0o600)
            app.connect_local_code()
            app.connect_local_code()
            self.assertTrue(self.b.connected())
            self.assertEqual(app.local_code_entry(), 'claude')
            self.assertEqual(list(claude_cli.candidates(str(self.local.parent))), [self.b.native])
            self.b.apply(restoring=True)
            self.assertFalse(self.b.requested())
            self.assertEqual(self.originals, self.read_links())

    def test_does_not_bind_development_or_unrequested_install(self):
        self.b.schedule()
        guard.Application().connect_local_code()
        self.assertEqual(self.originals, self.read_links())
        self.b.apply(restoring=True)
        self.assertEqual(self.originals, self.read_links())

    def test_do_not_overwrite_other_cli_or_redirect_from_receipt(self):
        self.b.schedule()
        self.local.unlink()
        self.local.write_text('user file')
        with self.assertRaises(ValueError):
            self.b.apply()
        self.assertEqual(self.local.read_text(), 'user file')
        self.assertEqual(os.readlink(self.managed), self.originals[0])
        self.b.record.write_text(json.dumps({'version': 1, 'original': {str(self.local): 'other'}}))
        with self.assertRaises(ValueError):
            self.b.check()

    def test_rolls_back_if_second_exchange_fails(self):
        self.b.schedule()
        def fail_local(link, old, new):
            if link == self.local:
                raise OSError('busy')
            Binding.replace_link(link, old, new)
        with patch.object(self.b, 'replace_link', side_effect=fail_local), self.assertRaises(OSError):
            self.b.apply()
        self.assertEqual(self.read_links(), self.originals)

    def test_republished_link_is_repaired_without_restart(self):
        self.b.schedule()
        with patch.object(guard, '__file__', self.installed):
            app = guard.Application()
            app.connect_local_code()
            self.managed.unlink()
            self.managed.symlink_to(self.b.native)
            self.assertEqual(app.local_code_entry(), 'claude')
            self.assertEqual(os.readlink(self.local), str(self.b.command))
            self.assertEqual(os.readlink(self.managed), str(self.b.command))
            self.assertTrue(self.b.connected())

    def test_never_rewrite_unknown_upgrade_or_reactivate_after_restore(self):
        self.b.schedule()
        with patch.object(guard, '__file__', self.installed):
            app = guard.Application()
            app.connect_local_code()
            self.managed.unlink()
            self.managed.symlink_to('/custom/command')
            self.assertEqual(app.local_code_entry(), 'changed')
            self.assertEqual(os.readlink(self.managed), '/custom/command')
            self.managed.unlink()
            self.managed.symlink_to(self.b.native)
            app.code_check_at = 0
            self.assertEqual(app.local_code_entry(), 'claude')
            self.b.apply(restoring=True)
            app.code_check_at = 0
            self.assertEqual(app.local_code_entry(), 'guard')
            self.assertEqual(self.read_links(), self.originals)

    def test_missing_or_invalid_signature_wont_fall_back(self):
        self.b.schedule()
        self.b.apply()
        with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1)) as verify:
            with self.assertRaises(claude_cli.Refused):
                claude_cli.executable(str(self.local.parent))
            verify.assert_called_once()
            self.assertEqual(verify.call_args.args[0][-1], str(self.b.native))
            self.b.native.unlink()
            with self.assertRaises(claude_cli.Refused):
                claude_cli.executable(str(self.local.parent))

    async def test_second_instance_cannot_activate_pending_binding(self):
        import fcntl
        self.b.schedule()
        with (self.b.support / 'guard.lock').open('w') as lock, patch.object(guard, '__file__', self.installed):
            fcntl.flock(lock, fcntl.LOCK_EX)
            app = guard.Application()
            with self.assertRaisesRegex(ValueError, '已在运行'):
                await app.setup()
            app.lock.close()
            self.assertEqual(self.originals, self.read_links())
