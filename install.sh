#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
bash build.sh
/usr/bin/python3 scripts/migrate-checks-state.py
BACKUP_DIR="$HOME/Library/Application Support/ClashForClaude/backups/$(date +%Y%m%d-%H%M%S)-install"
/usr/bin/python3 - "$PWD/build" "$BACKUP_DIR" <<'PY'
import ctypes,os,pathlib,subprocess,sys,uuid
build,backup=map(pathlib.Path,sys.argv[1:])
destination=pathlib.Path.home()/'Applications'
destination.mkdir(exist_ok=True);backup.mkdir(parents=True)
libc=ctypes.CDLL(None,use_errno=True)
libc.renamex_np.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_uint32]
libc.renamex_np.restype=ctypes.c_int
prepared=[]
names=['Clash Monitor.app','Clash Monitor Checks.app','Claude Gateway.app']
legacy={'Clash Monitor.app':'Clash for Claude.app',
        'Clash Monitor Checks.app':'Clash for Claude Checks.app'}
if os.environ.get('CFC_CHROMIUM_APP'):
    names.append('Clash Chromium.app')
for name in names:
    stage=destination/('.cfc-install-'+uuid.uuid4().hex+'.app')
    subprocess.run(['/usr/bin/ditto',str(build/name),str(stage)],check=True)
    subprocess.run(['/usr/bin/codesign','--verify','--deep','--strict',str(stage)],check=True)
    prepared.append((name,stage))
for name,stage in prepared:
    target=destination/name
    current=target
    if not current.exists() and name in legacy:
        current=destination/legacy[name]
    if current.exists():
        if libc.renamex_np(os.fsencode(current),os.fsencode(stage),2):
            raise OSError(ctypes.get_errno(),'atomic app replacement failed')
        if current!=target:os.rename(current,target)
        os.rename(stage,backup/name)
    else:os.rename(stage,target)
    print('Installed: '+str(target))
print('Backup: '+str(backup))
command=destination/'Clash Monitor.app/Contents/Resources/Claude Code.command'
entry=pathlib.Path.home()/'.local/bin/claude-guard'
entry.parent.mkdir(parents=True,exist_ok=True)
try:
    entry.symlink_to(command)
except FileExistsError:
    if not entry.is_symlink() or os.readlink(entry)!=str(command):
        print('Existing command left untouched: '+str(entry))
    else:
        print('CLI: '+str(entry))
else:
    print('CLI: '+str(entry))
PY
/usr/bin/python3 -IB scripts/monitor_retention.py
if [ "${1:-}" = "--dock" ]; then
  build/install-dock
  /usr/bin/killall Dock || true
fi
