#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
SDK="$(/bin/bash scripts/macos-sdk.sh)"
export SDKROOT="$SDK" MACOSX_DEPLOYMENT_TARGET=13.0
if [ "${CFC_PUBLIC_RELEASE:-}" = 1 ]; then
  # Public builds contain only the gateway suite and never import local applications.
  unset CFC_CHROMIUM_APP CFC_MIHOMO_BUNDLE CARGO_TARGET_DIR RUSTFLAGS
  export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build/home"$'\x1f'"--remap-path-prefix=$PWD=/build/source"
fi
"$HOME/.cargo/bin/cargo" build --release --locked --offline --manifest-path checks-rs/Cargo.toml
/usr/bin/python3 - <<'CLEAN'
import pathlib,shutil
for name in ('Clash Monitor.app','Clash Monitor Checks.app','Claude Gateway.app'):
    path=pathlib.Path('build')/name
    if path.exists():shutil.rmtree(path)
CLEAN
APP="$PWD/build/Clash Monitor.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks"
/usr/bin/xcrun clang -O3 -Wall -Wextra -Werror -dynamiclib -target arm64-apple-macosx13.0 \
  -install_name @rpath/CMStatus.dylib Sources/status.c -o "$APP/Contents/Frameworks/CMStatus.dylib"
/usr/bin/codesign --force --sign - "$APP/Contents/Frameworks/CMStatus.dylib"
/usr/bin/xcrun swiftc -sdk "$SDK" -parse-as-library -O -target arm64-apple-macosx13.0 \
  Sources/App.swift Sources/Setup.swift Sources/ChecksApp.swift Sources/ConsoleView.swift -o "$APP/Contents/MacOS/ClashForClaude" -framework SwiftUI -framework AppKit -framework WebKit
cp checks-rs/target/release/cfc-checks "$APP/Contents/MacOS/cfc-checks"
/usr/bin/codesign --force --sign - "$APP/Contents/MacOS/cfc-checks"
ditto Sources/ChecksWeb "$APP/Contents/Resources/ChecksWeb"
cp Sources/guard.py Sources/setup_checks.py Sources/leak_monitor.py Sources/desktop_update.py Sources/update_checks.py "$APP/Contents/Resources/"
cp Sources/resident.py Sources/relay.py Sources/delivery.py Sources/handoff.py Sources/failover.py Sources/release_signers scripts/monitor_retention.py "$APP/Contents/Resources/"
cp Sources/native_status.py Sources/firewall.py Sources/firewall_watch.py Sources/vpn_check.py Sources/managed_mihomo.py Sources/health_probe.py "$APP/Contents/Resources/"
cp Sources/santa_policy.py Sources/claude_updates.py Sources/claude_published.py Sources/claude_runtime.py Sources/claude_cli.py Sources/claude_binding.py "Sources/Claude Code.command" Sources/proxy_panel.py "$APP/Contents/Resources/"
chmod +x "$APP/Contents/Resources/proxy_panel.py" "$APP/Contents/Resources/Claude Code.command"
/usr/bin/xcrun swiftc -sdk "$SDK" Sources/Icon.swift -o build/make-icon -framework AppKit
build/make-icon build/AppIcon.iconset
/usr/bin/iconutil -c icns build/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns"
/usr/bin/python3 - "$APP" <<'PY'
import pathlib, plistlib, sys
p=pathlib.Path(sys.argv[1])/'Contents/Info.plist'
with p.open('wb') as f:
    plistlib.dump(dict(CFBundleName='Clash Monitor', CFBundleDisplayName='Clash Monitor',
        CFBundleIdentifier='local.clashforclaude.app', CFBundleExecutable='ClashForClaude',
        CFBundlePackageType='APPL', CFBundleShortVersionString='0.6.2', CFBundleVersion='48', CFBundleIconFile='AppIcon',
        CFBundleURLTypes=[dict(CFBundleURLName='local.clashforclaude.launch', CFBundleURLSchemes=['clashforclaude'])],
        LSMinimumSystemVersion='13.0', NSHighResolutionCapable=True,
        NSPrincipalClass='NSApplication'), f)
PY
/usr/bin/codesign --force --sign - "$APP"
echo "$APP"
DOCK_APP="$PWD/build/Claude Gateway.app"
mkdir -p "$DOCK_APP/Contents/MacOS" "$DOCK_APP/Contents/Resources"
/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 Sources/DockLauncher.swift \
  -o "$DOCK_APP/Contents/MacOS/ClaudeGateway" -framework AppKit
/usr/bin/python3 - "$DOCK_APP" <<'PY'
import os,pathlib,plistlib,sys,shutil
app=pathlib.Path(sys.argv[1]); icon='AppIcon'
local_icons=[] if os.environ.get('CFC_PUBLIC_RELEASE')=='1' else [
    pathlib.Path('/Applications/Claude.app'),pathlib.Path.home()/'Applications/Claude.app',
    pathlib.Path.home()/'Downloads/Claude.app',pathlib.Path.home()/'Applications/Claude Gateway.app']
for original in local_icons:
    if not original.exists(): continue
    with (original/'Contents/Info.plist').open('rb') as f:info=plistlib.load(f)
    filename=info.get('CFBundleIconFile','')
    if filename and not filename.endswith('.icns'):filename+='.icns'
    source=original/'Contents/Resources'/filename
    if filename and source.is_file():
        shutil.copy2(source,app/'Contents/Resources/AppIcon.icns');break
else:
    shutil.copy2('build/Clash Monitor.app/Contents/Resources/AppIcon.icns',app/'Contents/Resources/AppIcon.icns')
with (app/'Contents/Info.plist').open('wb') as f:
    plistlib.dump(dict(CFBundleName='Claude Gateway', CFBundleDisplayName='Claude · 受保护入口',
        CFBundleIdentifier='local.clashforclaude.claude-entry',CFBundleExecutable='ClaudeGateway',
        CFBundlePackageType='APPL',CFBundleShortVersionString='0.6.2',CFBundleVersion='48',
        CFBundleIconFile=icon,LSUIElement=True,LSMinimumSystemVersion='13.0',NSHighResolutionCapable=True),f)
PY
/usr/bin/codesign --force --sign - "$DOCK_APP"
echo "$DOCK_APP"
/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 Sources/DockInstall.swift \
  -o build/install-dock -framework Foundation
CHECKS_APP="$PWD/build/Clash Monitor Checks.app"
mkdir -p "$CHECKS_APP/Contents/MacOS" "$CHECKS_APP/Contents/Resources"
/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 \
  Sources/ChecksLauncher.swift -o "$CHECKS_APP/Contents/MacOS/ClashForClaudeChecks" \
  -framework SwiftUI -framework AppKit -framework WebKit -framework Network
cp "$APP/Contents/Resources/AppIcon.icns" "$CHECKS_APP/Contents/Resources/AppIcon.icns"
/usr/bin/python3 - "$CHECKS_APP" <<'PY'
import pathlib,plistlib,sys
p=pathlib.Path(sys.argv[1])/'Contents/Info.plist'
with p.open('wb') as f:
    plistlib.dump(dict(CFBundleName='Clash Monitor Checks',CFBundleDisplayName='Clash Monitor · 完整检测',
        CFBundleIdentifier='local.clashforclaude.checks',CFBundleExecutable='ClashForClaudeChecks',
        CFBundlePackageType='APPL',CFBundleShortVersionString='0.6.2',CFBundleVersion='48',CFBundleIconFile='AppIcon',
        CFBundleURLTypes=[dict(CFBundleURLName='local.clashforclaude.checks.gateway',CFBundleURLSchemes=['clashforclaude-checks'])],
        LSUIElement=True,LSMinimumSystemVersion='13.0',NSHighResolutionCapable=True,NSPrincipalClass='NSApplication'),f)
PY
/usr/bin/codesign --force --sign - "$CHECKS_APP"
echo "$CHECKS_APP"
if [ -n "${CFC_CHROMIUM_APP:-}" ]; then
    bash scripts/package-chromium.sh "$CFC_CHROMIUM_APP" "$SDK"
fi
