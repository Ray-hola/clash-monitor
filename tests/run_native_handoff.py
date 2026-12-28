"""Temporary native app instances, actual peer authentication, signed install and live stream."""
from pathlib import Path
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from run_handoff import release, hot

SWIFT = r'''
@main struct RealConsole {
    @MainActor static func main() async throws {
        NSApplication.shared.setActivationPolicy(.prohibited)
        let suite = "local.test.monitor." + UUID().uuidString
        let prefs = UserDefaults(suiteName: suite)!
        prefs.set(true, forKey: "SetupAcknowledged")
        let m = GuardModel(preferences: prefs)
        prefs.removePersistentDomain(forName: suite)
        m.start()
        let root = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent()
        guard root.path.hasPrefix("/private/tmp/") else { fatalError("test directory required") }
        for _ in 0..<400 {
            try await Task.sleep(nanoseconds:50_000_000)
            if m.fatal { throw NSError(domain: m.reason, code: 1) }
            if m.ready && m.servicePID > 0 {
                let path = root.appendingPathComponent(m.consoleVersion)
                if !FileManager.default.fileExists(atPath: path.path) {
                    try "\(m.servicePID) \(m.port)".write(to: path, atomically:true, encoding:.utf8)
                }
                if m.consoleVersion == "9.9.9" && m.transferVersion == "9.9.9" && !m.switching {
                    m.send("quit")
                    try await Task.sleep(nanoseconds:300_000_000)
                    m.shutdown()
                    return
                }
            }
        }
        m.shutdown()
        fatalError("timeout")
    }
}
'''

STUB = r'''
import sys, pathlib, asyncio, os, traceback, subprocess
here = pathlib.Path(__file__).parent
home = here.parents[3]
assert str(home).startswith('/private/tmp/') and (home / 'isolated').is_file()
sys.path.insert(0, str(here))
import gateway_fixture as g, resident, delivery, handoff, monitor_retention
g.HOME, g.SUPPORT = home, home / 'private'
monitor_retention.APPS[handoff.MAIN] = ('local.monitor.temp-test', 'ClashForClaude')
delivery.SIGNERS = (home / 'test.pub').read_bytes()
delivery.get = lambda port, host, path, *a, **kw: (home / path.split('/')[-1]).read_bytes()
def launch(path):
    assert path == home / 'Applications/Clash Monitor.app'
    subprocess.Popen([path / 'Contents/MacOS/ClashForClaude'], start_new_session=True)
handoff.launch_console = launch
async def echo(r,w):
    try:
        while data := await r.read(8192):
            w.write(data)
            await w.drain()
    finally:
        w.close()
async def main():
    a = g.Application()
    a.quit = asyncio.Event()
    server = await asyncio.start_server(echo, '127.0.0.1', 0)
    a.gate = g.Gate(server.sockets[0].getsockname()[1])
    port = await a.gate.start()
    a.gate.healthy()
    a.audit_current = lambda: True
    a.santa_state = lambda: dict(ok=True, enabled=True)
    a.release_checks.version = a.upgrades.active = a.upgrades.core = (home/'old').read_text()
    a.release_checks.monitor = dict(phase='available', latest='9.9.9')
    a.upgrades.checked = time.time()
    async def inspect():
        g.emit('setup',report=dict(proxy='ok',managed=False,cli='ok',santa='ready',
                                    enrolled=True,desktopManaged=True,checks=True))
    a.inspect_setup = inspect
    async def no_admin(*args):
        raise AssertionError('unexpected privilege request')
    a.authorize = no_admin
    a.snapshot = lambda:dict(ready=a.gate.permitted(), firewall=True, tun=True, vpn=True, port=port,
                             santa=a.santa_state(), runtime=a.upgrades.snapshot(),
                             monitor_update=a.release_checks.monitor)
    task = asyncio.create_task(a.commands())
    stream, w = await asyncio.open_connection('127.0.0.1', port)
    packets = 0
    try:
        for i in range(800):
            if task.done():
                await task
                break
            a.gate.healthy()
            data = str(i).encode()
            w.write(data)
            assert await asyncio.wait_for(stream.readexactly(len(data)), 1) == data
            packets += 1
            if (home / a.upgrades.core).exists():
                a.upgrades.tick()
            if i % 4 == 0:
                g.emit('status', **a.snapshot())
                (home/'phase').write_text(str(a.release_checks.monitor))
            await asyncio.sleep(.025)
        assert a.upgrades.active == '9.9.9' and a.quit.is_set(), a.release_checks.monitor
        assert a.gate.generation == 0
        (home/'pass').write_text(str(packets))
    finally:
        w.close()
        await a.console.close()
        await a.gate.close()
        server.close()
if '--attach' in sys.argv:
    resident.attach(g.SUPPORT)
else:
    import time
    try:
        asyncio.run(main())
    except BaseException:
        (home / 'error').write_text(traceback.format_exc())
        raise
'''


def test(tmp):
    env = os.environ.copy()
    env.pop('SDKROOT', None)
    sdk = subprocess.check_output(['/bin/bash', ROOT/'scripts/macos-sdk.sh'], text=True, env=env).strip()
    swift = (ROOT / 'Sources/App.swift').read_text().split('@main struct ClashForClaudeApp')[0]
    (tmp / 'App.swift').write_text(swift + SWIFT)
    subprocess.run(['/usr/bin/xcrun', 'swiftc', '-sdk', sdk, '-parse-as-library',
        '-target', 'arm64-apple-macosx13.0', tmp/'App.swift', 'Sources/Setup.swift', 'Sources/ChecksApp.swift',
        'Sources/ConsoleView.swift', '-o', tmp/'console', '-framework', 'SwiftUI', '-framework', 'AppKit',
        '-framework', 'WebKit'], cwd=ROOT, env=dict(env, SDKROOT=sdk), check=True)

    def prepare(app):
        if app.name != hot.MAIN:
            return
        contents = app / 'Contents'
        info = contents / 'Info.plist'
        metadata = plistlib.loads(info.read_bytes())
        metadata.pop('CFBundleURLTypes', None)
        metadata['CFBundleIdentifier'] = 'local.monitor.temp-test'
        info.write_bytes(plistlib.dumps(metadata))
        shutil.copyfile(tmp/'console', contents/'MacOS/ClashForClaude')
        res = contents/'Resources'
        for name in ('resident.py', 'handoff.py', 'delivery.py', 'relay.py', 'update_checks.py', 'failover.py'):
            shutil.copyfile(ROOT / 'Sources' / name, res / name)
        shutil.copyfile(ROOT / 'Sources/guard.py', res / 'gateway_fixture.py')
        (res / 'guard.py').write_text(STUB)
        subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', app], capture_output=True, check=True)

    old = tmp / 'Applications'
    (tmp/'isolated').touch()
    assets, signers = release(tmp, old, tmp/'new', '9.9.9', prepare)
    (tmp/'test.pub').write_bytes(signers)
    for name, data in assets.items():
        (tmp/name).write_bytes(data)
    info = old/hot.MAIN/'Contents/Info.plist'
    version = plistlib.loads(info.read_bytes())['CFBundleShortVersionString']
    (tmp/'old').write_text(version)
    p = subprocess.Popen([old/hot.MAIN/'Contents/MacOS/ClashForClaude'], cwd=tmp)
    try:
        for _ in range(260):
            if (tmp/'pass').exists() or (tmp/'error').exists():
                break
            time.sleep(.1)
        for name in ('error', 'phase', version, '9.9.9'):
            if (tmp/name).exists():
                print(name, (tmp/name).read_text())
        assert (tmp/'pass').exists()
        assert (tmp/version).read_bytes() == (tmp/'9.9.9').read_bytes()
        assert p.wait(timeout=4) == 0
        print('PASS two Swift consoles, same gateway PID and port, uninterrupted TCP responses', (tmp/'pass').read_text())
        time.sleep(.5)
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=4)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
        test(Path(folder))
