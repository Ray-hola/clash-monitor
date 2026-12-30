import os
import plistlib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Sources'))
import santa_policy as sa
import claude_runtime as rt
import guard


class PolicyTests(unittest.TestCase):
    def test_exact_scope_and_no_user_controlled_allow_path(self):
        rows = sa.rules(501)
        ids = {row['identifier'] for row in rows}
        self.assertEqual(len(ids), len(sa.IDENTITIES))
        for identifier in [sa.CLI, sa.DESKTOP, sa.DESKTOP + '.helper']:
            self.assertIn(sa.TEAM + ':' + identifier, ids)
        for row in rows:
            self.assertEqual(row['rule_type'], 'SIGNINGID')
            self.assertTrue(row['identifier'].startswith(sa.TEAM + ':'))
            self.assertEqual(row['policy'], 'CEL')
            if row['identifier'] == sa.TEAM + ':' + sa.CLI:
                self.assertEqual(row['cel_expr'], 'euid == 501 && (path.startsWith("/private/var/ClashMonitor-501/") || path.startsWith("/private/var/ClashMonitor-501-verified-cli/"))')
            else:
                self.assertEqual(row['cel_expr'], 'euid == 501 && path.startsWith("/private/var/ClashMonitor-501/")')
        for uid in (-1, 0, '501', 499, 10000):
            with self.assertRaises(ValueError):
                sa.rules(uid)

    def test_idempotent_repair_and_never_overwrite_other_policies(self):
        wanted = sa.rules(501)
        self.assertEqual(sa.missing(501, wanted), [])
        other = dict(wanted[0], identifier='OTHER:example')
        self.assertEqual(sa.missing(501, [other, *wanted[1:]]), wanted[:1])
        for key, new in [('cel_expr','true'),('comment','someone else'),('policy','ALLOWLIST')]:
            with self.assertRaises(ValueError):
                sa.missing(501,[dict(wanted[0], **{key:new})], migrate=True)
        old = [dict(wanted[0], cel_expr=wanted[1]['cel_expr']), *wanted[1:]]
        with self.assertRaises(ValueError):
            sa.missing(501, old)
        self.assertEqual(sa.missing(501, old, migrate=True), wanted[:1])

    def test_public_root_rejects_ordinary_user_owned_folder(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            path = Path(folder)
            path.chmod(0o755)
            with patch.object(sa, 'public', return_value=path), self.assertRaises(ValueError):
                sa.validate_public(501)

    def test_only_local_monitor_mode(self):
        import json
        for mode, sync, static in [('Lockdown', False, 0), ('Standalone',False,0), ('Monitor', True,0), ('Monitor',False,1)]:
            response = {'daemon': {'mode': mode, 'static_rules': static}, 'sync': {'server': 'management' if sync else ''}}
            with patch.object(sa,'run',return_value=json.dumps(response)), self.assertRaises(ValueError):
                sa.status()

    def test_santa_failure_only_refuses_new_claude_not_other_traffic(self):
        app = guard.Application()
        app.santa_required = True
        app.santa = dict(ok=False, detail='规则缺失')
        with patch.object(app, 'audit_current', return_value=True):
            self.assertEqual(app.code_status(), {'ok':False, 'error':'规则缺失'})
        with patch.object(app, 'audit_current', return_value=False):
            self.assertFalse(app.santa_state()['ok'])

    def test_stale_auditor_not_accepted(self):
        with patch.object(sa, 'configured', return_value=False):
            audit = sa.Auditor(501)
            self.assertIsNone(audit.sample())
        with patch.object(sa, 'configured', return_value=True), patch('time.monotonic', return_value=90):
            audit.result = (10,True,'old')
            self.assertFalse(audit.sample()['ok'])

    def test_santa_root_cannot_be_a_redirect_or_user_owned(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / 'runtime'
            folder.mkdir()
            with patch.object(sa, 'root', return_value=folder), self.assertRaises(ValueError):
                sa.validate_root(501)
            alias = folder.with_name('other')
            alias.symlink_to(folder)
            with patch.object(sa, 'root', return_value=alias), self.assertRaises(ValueError):
                sa.validate_root(501)

    def test_desktop_native_update_preserves_signed_layout_and_rejects_bad_upgrade(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as temp:
            base = Path(temp)
            source = base / 'source' / sa.MAIN
            source.parent.mkdir(parents=True)
            source.write_bytes(b'v1')
            (source.parents[1] / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleShortVersionString='1.0.0', CFBundleIdentifier=rt.DESKTOP,
                CFBundleExecutable='Claude')))
            (base / 'Library/Application Support/ClashForClaude').mkdir(parents=True)
            stage = base / 'protected'
            stage.mkdir()
            with patch.object(sa, 'root', return_value=stage), patch.object(rt, 'protected_directory', return_value=stage), \
                 patch.object(Path, 'home', return_value=base), \
                 patch.object(rt, 'bind_desktop_cache'), patch.object(rt, 'verify') as signature:
                target = rt.stage_desktop(source)
                self.assertEqual(target, stage / sa.MAIN)
                self.assertEqual(target.read_bytes(), b'v1')
                self.assertEqual(signature.call_count, 2)
                source.write_bytes(b'external update')
                inode = target.stat().st_ino
                self.assertEqual(rt.stage_desktop(source).read_bytes(), b'v1')
                self.assertEqual(target.stat().st_ino, inode)
                # Only a native change to the protected bundle takes effect.
                target.write_bytes(b'v2')
                self.assertEqual(rt.stage_desktop(source).read_bytes(), b'v2')
                signature.assert_called_with(target.parents[2], rt.DESKTOP)
                signature.side_effect = ValueError('bad')
                with self.assertRaises(ValueError):
                    rt.stage_desktop(source)
                self.assertEqual(target.read_bytes(), b'v2')
                self.assertEqual(target.stat().st_ino, inode)

    @unittest.skipUnless(sys.platform == 'darwin', 'APFS atomic exchange')
    def test_desktop_cache_is_reversible_and_preserves_future_updates(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            cache, target = Path(folder) / 'cli', Path(folder) / 'private'
            cache.mkdir()
            version = cache / '2.1.308'
            version.mkdir()
            (cache / 'exec-kill-invalidations.json').write_bytes(b'{}')
            before = version.stat().st_ino
            rt._bind_cache(cache, target)
            rt._bind_cache(cache, target)
            self.assertEqual(version.resolve(), target / '2.1.308')
            self.assertEqual(version.stat().st_ino, before)
            (cache / '2.1.309').mkdir()
            rt._bind_cache(cache, target, restore=True)
            self.assertFalse(cache.is_symlink())
            self.assertFalse(os.path.lexists(target))
            self.assertTrue((cache / '2.1.309').is_dir())
            self.assertEqual(version.stat().st_ino, before)

    def test_cache_never_overwrites_an_unknown_location_or_failed_exchange(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
            cache, target = Path(folder) / 'cli', Path(folder) / 'private'
            cache.mkdir()
            target.mkdir()
            with self.assertRaises(ValueError):
                rt._bind_cache(cache, target)
            target.rmdir()
            with patch.object(rt, '_swap', side_effect=OSError()), self.assertRaises(OSError):
                rt._bind_cache(cache, target)
            self.assertTrue(cache.is_dir())
            self.assertFalse(os.path.lexists(target))
            (cache / 'other').touch()
            with self.assertRaises(ValueError):
                rt._bind_cache(cache, target)
            alias = Path(folder) / 'other'
            alias.symlink_to(cache)
            with self.assertRaises(ValueError):
                rt._bind_cache(alias, target)
