import asyncio
import contextlib
import json
import os
from pathlib import Path
import pty
import select
import threading
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / 'Sources'
sys.path.insert(0, str(SOURCE))
import claude_cli as cli
import firewall_watch
from guard import Application, Gate


class ClaudeTests(unittest.TestCase):
    def test_requires_protected_identity_and_matching_peer(self):
        with patch('os.getgid', return_value=20), self.assertRaises(cli.Refused):
            cli.require_group()
        a, b = socket.socketpair()
        with a, b:
            cli.check_peer(b)
            with self.assertRaises(cli.Refused):
                cli.check_peer(b, protected=True)

    def test_version_order_and_signature(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(cli, 'HOME', Path(tmp)), patch.object(cli, 'SUPPORT', Path(tmp) / 'support'):
            root = Path(tmp) / 'Library/Application Support/Claude/claude-code'
            for version in ('2.1.100', '2.1.99', '2.1.101-dev'):
                path = root / version / 'hash/claude.app/Contents/MacOS/claude'
                path.parent.mkdir(parents=True)
                path.touch(mode=0o700)
            with patch('subprocess.run', return_value=subprocess.CompletedProcess([], 1)) as verify:
                with self.assertRaises(cli.Refused):
                    cli.executable('')
                calls = [call.args[0] for call in verify.call_args_list if 'claude-code/' in call.args[0][-1]]
                self.assertEqual([Path(cmd[-1]).parts[-6] for cmd in calls], ['2.1.100', '2.1.99'])
                self.assertIn('Q6L2SF6YDW', calls[0][-2])
                self.assertIn('com.anthropic.claude-code', calls[0][-2])

    def run_session(self, terminal=False, wrong_port=False):
        with contextlib.ExitStack() as stack:
            client, worker = [stack.enter_context(s) for s in socket.socketpair()]
            control, monitor = [stack.enter_context(s) for s in socket.socketpair()]
            client.settimeout(3)
            stack.enter_context(patch.object(cli, 'require_group'))
            stack.enter_context(patch.object(cli.claude_runtime, 'protected_directory', return_value=None))
            stack.enter_context(patch.object(cli, 'executable', return_value='/usr/bin/python3'))
            stack.enter_context(patch.object(cli, 'panel', return_value=contextlib.nullcontext(control)))
            cli.send(monitor, ok=True, pid=77, port=1235 if wrong_port else 1234)
            work = stack.enter_context(tempfile.TemporaryDirectory(prefix='cli workspace '))
            files = [stack.enter_context(tempfile.TemporaryFile()) for _ in range(3)]
            fds = [file.fileno() for file in files]
            program = ('import json,os,sys,subprocess; print(json.dumps([os.getcwd(),sys.argv[1:],'
                       'sys.stdin.read(),os.getenv("no_proxy"),os.getenv("NO_PROXY"),'
                       'subprocess.check_output(["/usr/bin/printenv","https_proxy"],text=True).strip()]));'
                       'print("stderr",file=sys.stderr);sys.exit(42)')
            if terminal:
                master, slave = pty.openpty()
                stack.callback(os.close, master)
                stack.callback(os.close, slave)
                fds = [slave] * 3
                program = ('import os,sys;print(os.isatty(0),os.isatty(1),os.isatty(2),'
                           'os.tcgetpgrp(0)==os.getpgrp(),os.open("/dev/tty",os.O_RDONLY)>0);sys.exit(42)')
            files[0].write(b'pipe input')
            files[0].seek(0)
            socket.send_fds(client, [b'C'], fds)
            args = ['-I', '-B', '-c', program, 'a b', '$(exit 1)', '中文']
            cli.send(client, cwd=work, env={'PATH': '/usr/bin', 'no_proxy': '*', 'HTTPS_PROXY': 'http://bad'},
                     args=args, pty=terminal)
            if wrong_port:
                with patch('subprocess.Popen') as launch, self.assertRaises(cli.Refused):
                    cli.session(worker, 99, 77, 1234)
                launch.assert_not_called()
                return
            if terminal:
                output = []
                def read_output():
                    if select.select([master], [], [], 5)[0]:
                        output.append(os.read(master, 100).strip())
                reader = threading.Thread(target=read_output)
                reader.start()
            cli.session(worker, 99, 77, 1234)
            self.assertEqual(cli.receive(client), {'exit': 42})
            client.shutdown(socket.SHUT_WR)
            if terminal:
                reader.join(6)
                self.assertEqual(output[0], b'True True True True True')
            else:
                files[1].seek(0)
                files[2].seek(0)
                self.assertEqual(json.load(files[1]), [os.path.realpath(work), args[4:], 'pipe input',
                                                       '', '', 'http://127.0.0.1:1234'])
                self.assertEqual(files[2].read(), b'stderr\n')

    def test_pipes_working_directory_child_proxy_and_exit(self):
        self.run_session()

    def test_interactive_controlling_terminal(self):
        self.run_session(terminal=True)

    def test_mismatched_port_never_executes(self):
        self.run_session(wrong_port=True)


class AdmissionTests(unittest.IsolatedAsyncioTestCase):
    async def test_read_only_discovery_and_recheck(self):
        app = Application()
        app.gate = Gate(7893)
        port = await app.gate.start()
        self.addAsyncCleanup(app.gate.close)
        app.gate.healthy()
        app.firewall_ok = True
        app.audit_stamp = firewall_watch.now()
        app.code_pid = os.getpid()
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, patch('guard.SUPPORT', Path(tmp)), \
             patch.object(cli, 'SUPPORT', Path(tmp)):
            await app.start_panel()
            async def call(data):
                reader, writer = await asyncio.open_unix_connection(str(app.panel_socket))
                self.addCleanup(writer.close)
                writer.write(data + b'\n')
                await writer.drain()
                return reader, writer
            async def status():
                reader, _ = await call(b'code-status')
                return json.loads(await asyncio.wait_for(reader.readline(), 2))
            try:
                self.assertFalse((await status())['ok'])
                self.assertFalse(await (await call(b'block'))[0].read())
                self.assertFalse(app.gate.manual)
                app.identity = os.getgid()
                _, launcher = await call(b'code-listen')
                await asyncio.sleep(0.03)
                self.assertEqual(await status(), dict(ok=True, pid=os.getpid(), port=port))
                request = f'code-start {os.getpid()}'.encode()
                self.assertFalse(await (await call(b'code-start 1'))[0].read())
                app.set_manual(True)
                self.assertFalse(await (await call(request))[0].read())
                self.assertFalse((await status())['ok'])
                app.set_manual(False)
                app.gate.healthy()
                app.audit_stamp = 0
                self.assertFalse((await status())['ok'])
                app.audit_stamp = firewall_watch.now()
                reader, session = await call(request)
                self.assertEqual(json.loads(await reader.readline())['port'], port)
                self.assertEqual(app.code_sessions, 1)
                session.close()
                launcher.close()
                await asyncio.sleep(0.03)
                self.assertEqual(app.code_sessions, 0)
                self.assertFalse((await status())['ok'])
            finally:
                await app.close_panel()


    async def check_block_and_resume(self, app, command, cwd):
        async def echo(reader, writer):
            try:
                while True:
                    line = await reader.readline()
                    if not line:
                        break
                    writer.write(line)
                    await writer.drain()
            finally:
                writer.close()

        async with await asyncio.start_server(echo, '127.0.0.1', 0) as upstream:
            port = upstream.sockets[0].getsockname()[1]
            app.gate.upstream_port = port
            other, writer = await asyncio.open_connection('127.0.0.1', port)
            app.audit_stamp = firewall_watch.now()
            app.gate.healthy()
            client = await asyncio.create_subprocess_exec(*command, '-u', '-c', """
import os, socket, time, urllib.parse
url = urllib.parse.urlsplit(os.environ['HTTPS_PROXY'])
for text in (b'before', b'after'):
    with socket.create_connection((url.hostname, url.port), timeout=6) as conn:
        conn.sendall(text + b'\\n')
        print(conn.recv(32).strip().decode())
        if text == b'before':
            assert not conn.recv(1)
            print('blocked')
time.sleep(12)
""", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
            try:
                self.assertEqual(await asyncio.wait_for(client.stdout.readline(), 4), b'before\n')
                app.set_manual(True)
                self.assertEqual(await asyncio.wait_for(client.stdout.readline(), 2), b'blocked\n')
                writer.write(b'unrelated\n')
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(other.readline(), 2), b'unrelated\n')
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(client.stdout.readline(), 0.15)
                app.set_manual(False)
                app.gate.healthy()
                self.assertEqual(await asyncio.wait_for(client.stdout.readline(), 2), b'after\n')
                client.terminate()
                self.assertEqual(await asyncio.wait_for(client.wait(), 3), 143)
            finally:
                writer.close()
                if client.returncode is None:
                    client.kill()
                    await client.wait()

    async def test_full_launcher_interactive_and_pipe(self):
        # Real Darwin local sockets, worker exec, pseudo-terminal and session
        # accounting. Substitute only the group, executable and temporary paths.
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp, patch('guard.SUPPORT', Path(tmp)):
            root = Path(tmp)
            app = Application()
            app.identity = os.getgid()
            app.gate = Gate(7893)
            port = await app.gate.start()
            self.addAsyncCleanup(app.gate.close)
            app.firewall_ok = True
            app.gate.healthy()
            await app.start_panel()
            bootstrap = f"""
import sys, pathlib, os, runpy
sys.path.insert(0, {str(SOURCE)!r})
import claude_cli as cli
cli.HERE = cli.SUPPORT = pathlib.Path({tmp!r})
cli.require_group = lambda: None
# This fixture runs Python as the ordinary account. Do not consult or
# write to a real enrolled user's protected Claude runtime.
cli.claude_runtime.protected_directory = lambda: None
"""
            (root / 'claude_cli.py').write_text(bootstrap + """
cli.executable = lambda _: '/usr/bin/python3'
cli.worker(*map(int,sys.argv[1:]))
""")
            client_code = bootstrap + """
original = cli.check_peer
cli.check_peer = lambda channel, pid=None, protected=False: original(channel, pid)
sys.argv[0] = 'claude-guard'
sys.exit(runpy.run_path(str(pathlib.Path(sys.path[0]) / 'Claude Code.command'))['main'](sys.argv[1:]))
"""
            command = ['/usr/bin/python3', '-I', '-B', '-c']
            broker = await asyncio.create_subprocess_exec(*command, bootstrap + f'cli.serve({os.getpid()}, {port})')
            app.code_pid = broker.pid
            try:
                for _ in range(100):
                    if broker.pid in app.code_launchers:
                        break
                    await asyncio.sleep(0.02)
                self.assertIn(broker.pid, app.code_launchers)
                app.audit_stamp = firewall_watch.now()
                client = await asyncio.create_subprocess_exec(*command, client_code, '-c',
                    'import os,sys;print(os.getcwd(),sys.stdin.read(),os.getenv("HTTP_PROXY"));sys.exit(17)',
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp)
                out, err = await asyncio.wait_for(client.communicate(b'terminal'), 8)
                self.assertEqual(client.returncode, 17, err)
                self.assertEqual(out.decode().strip(), f'{os.path.realpath(tmp)} terminal http://127.0.0.1:{port}')
                app.audit_stamp = firewall_watch.now()
                master, slave = pty.openpty()
                try:
                    client = await asyncio.create_subprocess_exec(*command, client_code, '-c',
                        'import sys,os;print("ready",os.isatty(0),flush=True);print("value",input())',
                        stdin=slave, stdout=slave, stderr=slave, cwd=tmp)
                    def collect(expected):
                        data = b''
                        while expected not in data and select.select([master], [], [], 3)[0]:
                            data += os.read(master, 1024)
                        return data
                    self.assertIn(b'ready True', await asyncio.to_thread(collect, b'ready True'))
                    self.assertEqual(app.code_sessions, 1)
                    os.write(master, b'hello\r')
                    self.assertIn(b'value hello', await asyncio.to_thread(collect, b'value hello'))
                    code = await asyncio.wait_for(client.wait(), 4)
                    if code:
                        self.fail(str(await asyncio.to_thread(collect, b"Error:")))
                finally:
                    os.close(master)
                    os.close(slave)
                await self.check_block_and_resume(app, command + [client_code], tmp)
            finally:
                await app.close_panel()
                if broker.returncode is None:
                    try:
                        await asyncio.wait_for(broker.wait(), 3)
                    except asyncio.TimeoutError:
                        broker.kill()
                        await broker.wait()
                        self.fail('Launcher did not stop with the gateway')
                self.assertEqual(broker.returncode, 0)
                self.assertFalse(list(root.glob('code-*.sock')))
