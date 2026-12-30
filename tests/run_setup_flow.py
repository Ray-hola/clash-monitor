"""Run the native console against a temporary fake gateway, without any elevated actions."""
import argparse
import os
import plistlib
import shutil
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
STUB = """
import json, sys
from pathlib import Path

def emit(event, **fields):
    print(json.dumps(dict(event=event, **fields)), flush=True)

def status(ok):
    emit('status', ready=ok, firewall=ok, tun=True, vpn=ok,
         santa=dict(enabled=ok, ok=ok))

cancel = True
enrolled = False
status(False)
for line in sys.stdin:
    action = json.loads(line)['action']
    with Path(__file__).with_name('actions').open('a') as f:
        print(action, file=f)
    if action == 'quit':
        break
    if action == 'setup':
        emit('setup', report=dict(proxy='ok', managed=False, cli='ok', santa='ready',
                                  enrolled=enrolled, desktopManaged=False, checks=True))
    elif action == 'santa' and cancel:
        cancel = False
        emit('error', message='cancelled')
    elif action in ('santa', 'authorize'):
        enrolled = True
        status(True)
        emit('info', authorized=True)
"""

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--santa-pkg', type=Path, help='Test a private copy of the official installer without opening it')
    args = parser.parse_args()
    # The macOS Python launcher can inject the newest SDK even when Swift is older.
    env = os.environ.copy()
    env.pop('SDKROOT', None)
    sdk = subprocess.check_output(['/bin/bash', 'scripts/macos-sdk.sh'], cwd=ROOT, env=env, text=True).strip()
    with tempfile.TemporaryDirectory(prefix='cm') as folder:
        dest = Path(folder)
        source = (ROOT / 'Sources/App.swift').read_text().split('@main struct ClashForClaudeApp')[0]
        (dest / 'App.swift').write_text(source)
        (dest / 'guard.py').write_text(STUB)
        subprocess.run(['/usr/bin/xcrun', 'swiftc', '-sdk', sdk, '-parse-as-library',
                        '-target', 'arm64-apple-macosx13.0', '-DCFC_STDIO_TEST_BACKEND',
                        dest / 'App.swift', 'Sources/ControlSocket.swift', 'Sources/ProxyView.swift',
                        'Sources/TrafficView.swift', 'Sources/SlotsAndHygieneView.swift',
                        'Sources/Setup.swift', 'Sources/ChecksApp.swift', 'Sources/ConsoleView.swift',
                        'tests/SetupFlow.swift',
                        '-o', dest / 'flow',
                        '-framework', 'SwiftUI', '-framework', 'AppKit', '-framework', 'WebKit',
                        '-framework', 'CryptoKit', '-framework', 'Security'],
                       cwd=ROOT, env=dict(os.environ, SDKROOT=sdk), check=True)
        subprocess.run([dest / 'flow', dest / 'actions'], cwd=dest, check=True, timeout=35)

        def make_bundle(name):
            contents = dest.resolve() / f'{name}.app/Contents'
            resources = contents / 'Resources'
            binary = contents / 'MacOS/TestFlow'
            binary.parent.mkdir(parents=True)
            shutil.copy2(dest / 'flow', binary)
            (contents / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleIdentifier=f'local.setup.tests.{name.lower()}',
                CFBundlePackageType='APPL',
                CFBundleExecutable=binary.name)))
            return contents, resources, binary

        # Native zero-Python runtime checks and native Santa tamper check (without copying Sources/*.py).
        native_contents, native_resources, native_binary = make_bundle('TestNative')
        native_installer = native_resources / 'Installers/santa-2026.11.pkg'
        native_installer.parent.mkdir(parents=True)
        native_installer.write_bytes(b'tampered-santa-pkg-payload' * 64)
        subprocess.run([native_binary, '--test-runtime-missing'], cwd=dest, check=True, timeout=30)
        for tool in ('cfc-gateway', 'cfc-checks', 'cm-helper'):
            tool_path = native_contents / 'MacOS' / tool
            tool_path.write_bytes(b'#!/bin/sh\nexit 0\n')
            tool_path.chmod(0o755)
        dylib_path = native_contents / 'Frameworks/CMStatus.dylib'
        dylib_path.parent.mkdir(parents=True)
        dylib_path.write_bytes(b'\x00' * 16)
        dylib_path.chmod(0o644)
        assert not list(native_contents.rglob('*.py'))
        subprocess.run([native_binary, '--test-runtime-present'], cwd=dest, check=True, timeout=30)
        subprocess.run([native_binary, '--test-damaged'], cwd=dest, check=True, timeout=30)

        if args.santa_pkg:
            contents, resources, binary = make_bundle('TestFull')
            installer = resources / 'Installers' / args.santa_pkg.name
            installer.parent.mkdir(parents=True)
            shutil.copyfile(args.santa_pkg, installer)
            assert not list(contents.rglob('*.py'))
            subprocess.run([binary, '--test-full'], cwd=dest, check=True, timeout=120)
            with installer.open('r+b') as stream:
                stream.seek(1024)
                changed = stream.read(1)[0] ^ 1
                stream.seek(1024)
                stream.write(bytes([changed]))
            subprocess.run([binary, '--test-damaged'], cwd=dest, check=True, timeout=30)
