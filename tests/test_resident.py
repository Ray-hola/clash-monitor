"""Real macOS peer identity, console detach, reconnect, same open TCP stream and hard stop."""
import asyncio
import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import guard
import relay

PARENT = r'''
#include <unistd.h>
#include <sys/wait.h>
int main(int argc, char **argv) {
  pid_t p = fork();
  if (p == 0) {
    execl("/usr/bin/python3", "python3", "-IB", "-u", argv[1], "--attach", NULL);
    _exit(1);
  }
  int status = 0;
  if (p < 0 || waitpid(p, &status, 0) < 0) return 2;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 3;
}
'''

# Production channel and command handling with a local echo upstream only.
FIXTURE = r'''
import sys, asyncio, pathlib, os, traceback
here = pathlib.Path(__file__).parent
sys.path.insert(0, (here / 'source').read_text())
import guard, resident
resident.SCRIPT = here / 'guard.py'
def tick(s):
    with (here / 'events').open('a') as out:
        print(s, file=out)
tick(sys.argv[-1])
identify = resident.identify
def peer(sock, role):
    try:
        result = identify(sock, role)
        tick((role, result))
        return result
    except BaseException as exc:
        tick(repr(exc))
        raise
resident.identify = peer
guard.SUPPORT = here / 'private'
async def echo(reader, writer):
    try:
        while data := await reader.read(1024):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
async def run():
    app = guard.Application()
    app.quit = asyncio.Event()
    server = await asyncio.start_server(echo, '127.0.0.1', 0)
    app.gate = guard.Gate(server.sockets[0].getsockname()[1])
    port = await app.gate.start()
    app.gate.healthy()
    app.audit_current = lambda: True
    app.snapshot = lambda: dict(pid=os.getpid(), port=port, ready=app.gate.permitted())
    async def unexpected(*a):
        raise AssertionError('unexpected authorization')
    app.authorize = unexpected
    task = asyncio.create_task(app.commands())
    try:
        await asyncio.wait_for(task, 18)
    finally:
        await app.console.close()
        await app.gate.close()
        server.close()
if '--attach' in sys.argv:
    resident.attach(guard.SUPPORT)
else:
    try:
        asyncio.run(run())
    except Exception:
        (here / 'error').write_text(traceback.format_exc())
        raise
'''


class ResidentTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_detach_and_reconnect(self):
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp:
            root = Path(tmp)
            here = root / 'Resources'
            here.mkdir()
            (here / 'source').write_text(str(ROOT / 'Sources'))
            (here / 'guard.py').write_text(FIXTURE)
            (root / 'MacOS').mkdir()
            exe = root / 'MacOS/ClashForClaude'
            env = os.environ.copy()
            env.pop('SDKROOT', None)
            sdk = subprocess.check_output(['/bin/bash', ROOT / 'scripts/macos-sdk.sh'], env=env, text=True).strip()
            await asyncio.to_thread(subprocess.run, ['/usr/bin/cc', '-isysroot', sdk, '-x', 'c', '-', '-o', exe],
                                    input=PARENT, text=True, check=True, env=dict(env, SDKROOT=sdk))

            async def connect():
                p = await asyncio.create_subprocess_exec(exe, here / 'guard.py',
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
                p.stdin.write(b'{"action":"auto-authorize"}\n')
                async def event():
                    try:
                        line = await asyncio.wait_for(p.stdout.readline(), 12)
                    except asyncio.TimeoutError:
                        p.stdin.close()
                        self.fail([(f.name, f.read_text()) for f in [here / 'error', here / 'events'] if f.exists()])
                    self.assertTrue(line, (here / 'error').read_text() if (here / 'error').exists() else (here / 'events').read_text())
                    return json.loads(line)
                self.assertEqual((await event())['event'], 'attached')
                status = await event()
                self.assertTrue((await event())['authorized'])
                return p, status

            p, initial = await connect()
            r, w = await asyncio.open_connection('127.0.0.1', initial['port'])
            async def transmit(data):
                w.write(data)
                await w.drain()
                self.assertEqual(await asyncio.wait_for(r.readexactly(len(data)), 2), data)
            await transmit(b'before')
            p.stdin.close()
            await asyncio.wait_for(p.wait(), 3)
            await transmit(b'detached')
            # A different local client may not issue console commands.
            rr, ww = await asyncio.open_unix_connection(str(here / 'private/console-v1.sock'))
            ww.write(b'{"action":"block"}\n')
            try:
                self.assertFalse(await asyncio.wait_for(rr.read(128), 2))
            except ConnectionResetError:
                pass
            ww.close()
            p, again = await connect()
            self.assertEqual(initial, again)
            await transmit(b'after')
            p.stdin.write(b'{"action":"block"}\n')
            self.assertFalse(await asyncio.wait_for(r.read(1), 2))
            p.stdin.write(b'{"action":"quit"}\n')
            await asyncio.wait_for(p.wait(), 3)
            p.stdin.close()
            w.close()
            self.assertFalse((here / 'private/console-v1.sock').exists())

    async def test_worker_switch_keeps_shared_kill_switch(self):
        async def echo(reader, writer):
            try:
                while data := await reader.read(1024):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
        server = await asyncio.start_server(echo, '127.0.0.1', 0)
        gate = guard.Gate(server.sockets[0].getsockname()[1])
        port = await gate.start()
        gate.healthy()
        seen = []
        async def newer(read, forward):
            async def record(data):
                seen.append(data)
                return await forward(data)
            await relay.transfer(read, record)
        async def connect():
            return await asyncio.open_connection('127.0.0.1', port)
        async def send(pair, data):
            pair[1].write(data)
            self.assertEqual(await asyncio.wait_for(pair[0].readexactly(len(data)), 2), data)
        a = await connect()
        try:
            await send(a, b'first')
            gate.worker = newer
            b = await connect()
            await send(b, b'second')
            await send(a, b'first-still-open')
            self.assertEqual(seen, [b'second', b'second'])
            gate.block('isolation failure')
            for reader, writer in (a, b):
                self.assertFalse(await asyncio.wait_for(reader.read(1), 2))
                writer.close()
        finally:
            await gate.close()
            server.close()
            await server.wait_closed()
