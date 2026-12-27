"""Run the native console against a temporary fake gateway, without any elevated actions."""
import os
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
