import asyncio
import importlib.util
import json
import os
import pathlib
import sqlite3
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('migration', ROOT / 'scripts/migrate-checks-state.py')
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class MigrationTests(unittest.TestCase):
    def test_only_checker_preferences_migrate_without_modifying_old_store(self):
        with tempfile.TemporaryDirectory() as name:
            home = pathlib.Path(name)
            path = home / 'Library/WebKit/local.clashforclaude.checks/WebsiteData/Default/a/b/LocalStorage/localstorage.sqlite3'
            path.parent.mkdir(parents=True)
            with sqlite3.connect(path) as db:
                db.execute('CREATE TABLE ItemTable (key TEXT, value BLOB)')
                db.executemany('INSERT INTO ItemTable VALUES (?,?)', [('cfc-checks-page', 'coffee'.encode('utf-16-le')), ('unrelated-login', b'keep')])
            original = path.read_bytes()
            migration.migrate(home)
            target = home / 'Library/Application Support/ClashForClaude/checks-state.json'
            self.assertEqual(json.loads(target.read_text()), {'cfc-checks-page': 'coffee'})
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.read_bytes(), original)
            target.write_text('{"cfc-checks-page":"claude"}')
            migration.migrate(home)
            self.assertEqual(json.loads(target.read_text())['cfc-checks-page'], 'claude')


class RustBridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_unenabled_protection_reports_actionable_reason_without_network_probe(self):
        calls = []
        async def endpoint(reader, writer):
            calls.append(True)
            writer.close()
        server = await asyncio.start_server(endpoint, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        process = await asyncio.create_subprocess_exec(str(ROOT / 'checks-rs/target/release/cfc-checks'),
            'serve', '--port', str(port), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
        try:
            process.stdin.write((json.dumps(dict(op='gateway', port=port, ready=True, firewall=False,
                manual=False, tun=True, vpn=True, reason='not enabled'))+'\n').encode())
            await process.stdin.drain()
            while True:
                message = json.loads(await asyncio.wait_for(process.stdout.readline(), 4))
                if message.get('needs_protection'):
                    self.assertFalse(message['ready'])
                    self.assertIn('尚未启用系统保护', message['reason'])
                    break
            process.stdin.write(b'{"id":"blocked","op":"probe","key":"claude-ai"}\n')
            await process.stdin.drain()
            while True:
                message = json.loads(await asyncio.wait_for(process.stdout.readline(), 4))
                if message.get('id') == 'blocked':
                    self.assertFalse(message['ok'])
                    self.assertTrue(message['paused'])
                    break
            self.assertFalse(calls, 'blocked diagnostics must not contact even the local proxy')
        finally:
            process.stdin.close()
            await asyncio.wait_for(process.wait(), 5)
            server.close()
            await server.wait_closed()

    async def test_paused_probe_never_bypasses_gateway_and_state_survives_restart(self):
        binary = ROOT / 'checks-rs/target/release/cfc-checks'
        self.assertTrue(binary.is_file(), 'Build the Rust backend before running integration tests')
        with tempfile.TemporaryDirectory() as name:
            async def run(commands):
                process = await asyncio.create_subprocess_exec(str(binary), 'serve', '--port', '1', env={**os.environ, 'HOME': name},
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                results = []
                try:
                    for i, command in enumerate(commands):
                        identifier = 'test' + str(i)
                        process.stdin.write((json.dumps(dict(id=identifier, **command))+'\n').encode())
                        await process.stdin.drain()
                        while True:
                            value = json.loads(await asyncio.wait_for(process.stdout.readline(), 5))
                            if value.get('event') == 'reply' and value.get('id') == identifier:
                                results.append(value)
                                break
                finally:
                    process.stdin.close()
                    await asyncio.wait_for(process.wait(), 5)
                return results
            first = await run([dict(op='init'), dict(op='probe', key='claude-ai'), dict(op='cache', entries={'cfc-checks-page':'coffee'}), dict(op='cache', entries={'other-app':'forbidden'})])
            self.assertEqual(len(first[0]['targets']), 48)
            self.assertEqual(first[0]['backend'], 'rust')
            self.assertFalse(first[1]['ok'])
            self.assertTrue(first[1]['paused'])
            self.assertTrue(first[2]['ok'])
            self.assertFalse(first[3]['ok'])
            second = await run([dict(op='init')])
            self.assertEqual(second[0]['cache'], {'cfc-checks-page':'coffee'})
