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
    with tempfile.TemporaryDirectory() as folder:
        dest = Path(folder)
        source = (ROOT / 'Sources/App.swift').read_text().split('@main struct ClashForClaudeApp')[0]
        (dest / 'App.swift').write_text(source)
        (dest / 'guard.py').write_text(STUB)
        subprocess.run(['/usr/bin/xcrun', 'swiftc', '-sdk', sdk, '-parse-as-library',
                        '-target', 'arm64-apple-macosx13.0', dest / 'App.swift', 'Sources/Setup.swift',
                        'Sources/ChecksApp.swift', 'Sources/ConsoleView.swift', 'tests/SetupFlow.swift',
                        '-o', dest / 'flow', '-framework', 'SwiftUI', '-framework', 'AppKit', '-framework', 'WebKit'],
                       cwd=ROOT, env=dict(os.environ, SDKROOT=sdk), check=True)
        subprocess.run([dest / 'flow', dest / 'actions'], cwd=dest, check=True, timeout=35)
        if args.santa_pkg:
            contents = dest.resolve() / 'Test Full.app/Contents'
            resources = contents / 'Resources'
            binary = contents / 'MacOS/TestFlow'
            binary.parent.mkdir(parents=True)
            shutil.copy2(dest / 'flow', binary)
            (contents / 'Info.plist').write_bytes(plistlib.dumps(dict(
                CFBundleIdentifier='local.setup.tests.full', CFBundlePackageType='APPL', CFBundleExecutable=binary.name)))
            installer = resources / 'Installers' / args.santa_pkg.name
            installer.parent.mkdir(parents=True)
            for source in [*ROOT.glob('Sources/*.py'), ROOT / 'Sources/release_signers']:
                shutil.copyfile(source, resources / source.name)
            shutil.copyfile(args.santa_pkg, installer)
            subprocess.run([binary, '--test-full'], cwd=dest, check=True, timeout=120)
            with installer.open('r+b') as stream:
                stream.seek(1024)
                changed = stream.read(1)[0] ^ 1
                stream.seek(1024)
                stream.write(bytes([changed]))
            subprocess.run([binary, '--test-damaged'], cwd=dest, check=True, timeout=30)
