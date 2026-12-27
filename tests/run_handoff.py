"""Install a synthetic next version in a new temporary home. No real apps or network."""
import asyncio
import hashlib
import io
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'Sources'))
import guard
import handoff as hot
import delivery


def release(tmp, old, new, version, prepare=None):
    for app in hot.APPS:
        source = ROOT / 'build' / app
        for dest in (old, new):
            shutil.copytree(source, dest / app)
            if prepare:
                prepare(dest / app)
        info = new / app / 'Contents/Info.plist'
        metadata = plistlib.loads(info.read_bytes())
        metadata['CFBundleShortVersionString'] = version
        metadata['CFBundleVersion'] = '999'
        info.write_bytes(plistlib.dumps(metadata))
        if app == hot.MAIN:
            path = new / hot.RESOURCES / 'relay.py'
            path.write_text(path.read_text() + '\n# compatible worker test\n')
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', new / app],
                       check=True, capture_output=True)
    key = tmp / 'one-use'
    subprocess.run(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key], check=True)
    signers = b'clash-monitor namespaces="clash-monitor-release" ' + (tmp / 'one-use.pub').read_bytes()
    data = io.BytesIO()
    title = 'Clash-Monitor-' + version + '-macOS-arm64'
    with zipfile.ZipFile(data, 'w', compression=zipfile.ZIP_DEFLATED) as out:
        for file in new.rglob('*'):
            out.write(file, Path(title) / file.relative_to(new))
    archive = data.getvalue()
    name = title + '.zip'
    manifest = tmp / 'SHA256SUMS.txt'
    manifest.write_text(f'{hashlib.sha256(archive).hexdigest()}  {name}\n')
    subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'sign', '-f', key,
                    '-n', 'clash-monitor-release', manifest], check=True, capture_output=True)
    signature = tmp / 'SHA256SUMS.txt.sig'
    assets = {name: archive, manifest.name: manifest.read_bytes(), signature.name: signature.read_bytes()}
    try:
        delivery.verify_manifest(assets[manifest.name], assets[signature.name], name)
    except delivery.UpdateError:
        pass
    else:
        raise AssertionError('production signer accepted test key')
    with patch.object(delivery, 'SIGNERS', signers):
        assert delivery.verify_manifest(assets[manifest.name], assets[signature.name], name)
        try:
            altered = b'a' * 64 + assets[manifest.name][64:]
            delivery.verify_manifest(altered, assets[signature.name], name)
        except delivery.UpdateError:
            pass
        else:
            raise AssertionError('modified manifest accepted')
    return assets, signers


async def main(tmp):
    home, new = tmp / 'simulated-home', tmp / 'next'
    apps = home / 'Applications'
    support = home / 'Library/Application Support/ClashForClaude'
    support.mkdir(parents=True)
    version = '9.9.9'
    assets, signers = await asyncio.to_thread(release, tmp, apps, new, version)
    old = hot.retention.signed_version(apps)
    assert old != version
    original = hot.fingerprint(apps / hot.RESOURCES)
    # A rollback after an interrupted multi-bundle swap must restore the old suite.
    change = hot.Transaction(home, support, old, version)
    def no_check():
        pass
    archive = assets['Clash-Monitor-' + version + '-macOS-arm64.zip']
    try:
        await asyncio.to_thread(change.prepare, archive, dict(original, **{'guard.py': b'changed'}), no_check)
    except delivery.UpdateError:
        assert change.stage is None
    else:
        raise AssertionError('different protection baseline accepted')
    await asyncio.to_thread(change.prepare, archive, original, no_check)
    def fail_after_one():
        if change.changed:
            raise delivery.UpdateError('injected stop')
    try:
        await asyncio.to_thread(change.activate, fail_after_one)
    except delivery.UpdateError:
        assert len(change.changed) == 1
    else:
        raise AssertionError('failure not injected')
    change.rollback()
    assert hot.retention.signed_version(apps) == old
    print('PASS signer pin, modified checksum and mid-swap rollback', flush=True)

    async def echo(r, w):
        try:
            while data := await r.read(4096):
                w.write(data)
                await w.drain()
        finally:
            w.close()
    upstream = await asyncio.start_server(echo, '127.0.0.1', 0)
    app = guard.Application()
    app.console = object()
    app.gate = guard.Gate(upstream.sockets[0].getsockname()[1])
    port = await app.gate.start()
    app.gate.healthy()
    app.audit_current = lambda: True
    app.santa_state = lambda: dict(ok=True)
    app.release_checks.version = old
    app.quit = asyncio.Event()
    events = []
    center = hot.Center(app, home, support, lambda name, **kw: events.append((name, kw)))
    center.baseline = original
    original_worker = app.gate.worker
    first = object()
    hot.resident.clients.add(first)
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    total = 0
    async def stream():
        nonlocal total
        while True:
            app.gate.healthy()
            data = f'continuous:{total}\n'.encode()
            writer.write(data)
            assert await asyncio.wait_for(reader.readexactly(len(data)), 2) == data
            total += 1
            await asyncio.sleep(.01)
    pump = asyncio.create_task(stream())
    async def simulate(case):
        nonlocal first
        app.release_checks.monitor = dict(phase='available', original=old, latest=version)
        other = object()
        loop = asyncio.get_running_loop()
        def acknowledge():
            center.acknowledge(first, version)
            assert not center.confirm[1].is_set()
            hot.resident.clients.add(other)
            center.acknowledge(other, version)
            if case == 'vanished':
                hot.resident.clients.remove(other)
        def launch(path):
            if case == 'timeout':
                raise subprocess.TimeoutExpired('open', 10)
            loop.call_soon_threadsafe(acknowledge)
        def get(p, host, target, *args, **kw):
            assert p == port and host == 'github.com'
            return assets[target.split('/')[-1]]
        count = total
        with patch.object(delivery, 'SIGNERS', signers), patch.object(delivery, 'get', side_effect=get), \
             patch.object(hot, 'launch_console', side_effect=launch):
            await center.run('monitor-apply')
        assert total > count and not pump.done() and app.gate.permitted() and app.gate.generation == 0
        target = version if case == 'success' else old
        assert center.active == target, app.release_checks.monitor
        assert hot.retention.signed_version(apps) == target
        assert events[-1] == ('replace', {'version': target})
        assert (app.gate.worker != original_worker) == (case == 'success')
        print('PASS', case, 'continuous TCP responses', total - count, 'active', target, flush=True)
    try:
        for case in ('timeout', 'vanished', 'success'):
            await simulate(case)
        backups = list((support / 'backups').iterdir())
        assert len(backups) == 1 and hot.retention.signed_version(backups[0], backup=True) == old
        print('PASS one rollback suite and no gateway restart')
    finally:
        pump.cancel()
        await asyncio.gather(pump, return_exceptions=True)
        writer.close()
        hot.resident.clients.clear()
        await app.gate.close()
        upstream.close()
        await upstream.wait_closed()


if __name__ == '__main__':
    if not sys.dont_write_bytecode:
        raise SystemExit('run with /usr/bin/python3 -IB tests/run_handoff.py')
    with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
        asyncio.run(main(Path(folder)))
