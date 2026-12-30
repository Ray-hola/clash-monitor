"""Replay transient delays against real local TCP streams, without touching PF or Clash."""
import asyncio
import json
import os
import time
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import guard as g
import firewall_watch as audit
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_failover import ENTRY, NODES


async def run(folder, cases):
    async def echo(r, w):
        try:
            while data := await r.read(65536):
                w.write(data)
                await w.drain()
        except OSError:
            pass
        finally:
            w.close()

    slowdown = ''
    requests = 0
    async def controller(r, w):
        nonlocal requests
        try:
            request = await r.readuntil(b'\r\n\r\n')
            if request.startswith(b'GET /proxies '):
                requests += 1
                label = 'path'
                payload = dict(proxies=NODES)
            else:
                assert request.startswith(b'GET /configs ')
                label = 'tun'
                payload = dict(tun={'enable': True, 'auto-route': True, 'device': 'utun4',
                                    'inet4-address': ['198.18.0.1/30']})
            if slowdown == label:
                await asyncio.sleep(.435)
            body = json.dumps(payload).encode()
            w.write(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
            await w.drain()
        except OSError:
            pass
        finally:
            w.close()

    path = folder / 'm.sock'
    backend = await asyncio.start_server(echo, '127.0.0.1', 0, backlog=256)
    local = backend.sockets[0].getsockname()[1]
    ctl = await asyncio.start_unix_server(controller, path)
    g.UPSTREAM_PORT = local
    g.CLASH_CONFIG = folder / "config.yaml"
    g.SUPPORT = folder
    g.clash_controller_path = lambda: path
    g.managed_mihomo.selected = lambda: False
    g.CLASH_CONFIG.write_text(json.dumps(dict(listeners=[dict(ENTRY[0], port=local)],
        proxies=[dict(name=k, type='vless', server=k+'.test', port=443, uuid='fixture') for k in ('aa','bb')])))
    route, view = await asyncio.to_thread(g.inspect_entry, enroll=True)
    app = g.Application()
    gate = app.gate = g.Gate(local, require_tun=True, require_vpn=True)
    gate.backend_current = app.backend_current
    gate.before_connect = app.admit_route
    app.route_pin = view.pin
    app.route_read_lock = asyncio.Lock()
    port = await gate.start()
    control = await asyncio.open_connection('127.0.0.1', local)

    async def exchange(stream, data):
        r, w = stream
        w.write(data)
        await w.drain()
        assert await asyncio.wait_for(r.readexactly(len(data)), 4) == data

    def renew():
        app.audit_sample(dict(ok=True, checked=audit.now(), count=3))
        gate.update_tun(True, 'utun4', 'fixture')
        gate.update_vpn(dict(ok=True))
        app.vpn_context = ('utun4', route, None)
        gate.healthy()

    async def run_tun():
        # Only the controller's response is delayed. Use a fixed successful
        # interface/route fixture, never the host's network settings.
        g.native = SimpleNamespace(check_interface=lambda *_: None)
        g._native_route = lambda *_: 1
        with patch.object(g.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout='interface: utun4')):
            task = asyncio.create_task(app.monitor_tun())
            try:
                before = gate.tun_checked
                while before == gate.tun_checked:
                    if task.done():
                        await task
                    await asyncio.sleep(.005)
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def run_pf():
        # Reproduce the worker's first timeout signal, followed by a full
        # clean sample. Unit tests also exercise the worker and actual timer.
        app.audit_sample(dict(ok=False, checked=audit.now(), reason='pfctl -sr timeout',
                              recheck_pf=hasattr(audit, 'PFReadTimeout')))
        await asyncio.sleep(.16)
        app.audit_sample(dict(ok=True, checked=audit.now(), count=3))

    streams = []
    stats = dict(cases=0, drops=0, preserved=0, controls=0, pauses=0, bytes_during_pause=0, batches=[])
    try:
        for scenario in cases:
            if not streams:
                renew()
                streams = await asyncio.gather(*(asyncio.open_connection('127.0.0.1', port) for _ in range(64)))
            await asyncio.gather(*(exchange(x, b'a'*2048) for x in streams))
            renew()
            start = requests
            results = await asyncio.gather(*(app.checked_entry() for _ in range(64)))
            assert results == [route]*64
            stats['batches'].append(requests - start)
            renew()
            generation = gate.generation
            slowdown = scenario
            if scenario == 'path':
                task = asyncio.create_task(app.admit_route())
            elif scenario == 'tun':
                task = asyncio.create_task(run_tun())
            else:
                task = asyncio.create_task(run_pf())
            await asyncio.sleep(.035 if scenario == 'pf' else .47)
            holding = gate.ready and not gate.permitted()
            sent = gate.upload
            for _, w in streams:
                if not w.is_closing():
                    w.write(b'b'*1024)
            await exchange(control, b'ordinary')
            stats['controls'] += 1
            await asyncio.sleep(.025)
            if holding and not gate.permitted():
                stats['pauses'] += 1
                stats['bytes_during_pause'] += gate.upload - sent
            await asyncio.wait_for(task, 3)
            slowdown = ''
            stats['cases'] += 1
            if generation != gate.generation or not gate.permitted():
                stats['drops'] += 1
                for _, w in streams:
                    w.close()
                streams = []
            else:
                data = await asyncio.wait_for(asyncio.gather(*(r.readexactly(1024) for r, _ in streams)), 4)
                assert data == [b'b'*1024]*64
                stats['preserved'] += len(data)
            print(scenario, stats, flush=True)
        renew()
        app.audit_sample(dict(ok=False, checked=audit.now(), reason='anchor changed'))
        assert not gate.ready and not gate.permitted()
        if streams:
            assert await asyncio.wait_for(streams[0][0].read(1), 2) == b''
        await exchange(control, b'control after block')
        print(json.dumps(dict(stats, hard_block=True, control_after_block=True)),flush=True)
    finally:
        for _, w in [*streams, control]:
            w.close()
        await gate.close()
        backend.close()
        ctl.close()
        await backend.wait_closed()
        await ctl.wait_closed()


async def exercise(folder, busy):
    burns = 0
    async def loaded_loop():
        nonlocal burns
        while True:
            # Only this test interpreter is busy. Keep the load bounded to
            # short bursts at low priority, even on a machine with spare cores.
            end = time.monotonic() + .020
            while time.monotonic() < end:
                sum(range(2000))
            burns += 1
            await asyncio.sleep(.012)
    workload = asyncio.create_task(loaded_loop()) if busy else None
    try:
        await run(folder, ['path', 'tun', 'pf'] * 4)
    finally:
        if workload:
            workload.cancel()
            await asyncio.gather(workload, return_exceptions=True)
            print('20 ms scheduler stalls:', burns, flush=True)


if __name__ == '__main__':
    busy = '--busy' in sys.argv[2:]
    if busy:
        os.nice(10)
    with tempfile.TemporaryDirectory(prefix='cm-load-', dir='/private/tmp') as folder:
        asyncio.run(exercise(Path(folder), busy))
