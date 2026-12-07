#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

chromium=$1
sdk=$2
metadata="$chromium/Contents/Info.plist"
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$metadata")" == org.chromium.Chromium ]]
[[ "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$metadata")" == Chromium ]]
/usr/bin/lipo "$chromium/Contents/MacOS/Chromium" -verify_arch arm64

stage=$(mktemp -d "$PWD/build/.clash-chromium.XXXXXX")
trap '/bin/rm -rf "$stage"' EXIT
app="$stage/Clash Chromium.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Helpers"
engine="$app/Contents/Helpers/Chromium.app"
/usr/bin/ditto "$chromium" "$engine"
# Chromium snapshots may have only linker signatures on their binaries. Seal
# the bundled copy from the inside out, preserving existing entitlements.
if ! /usr/bin/codesign --verify --deep --strict "$engine" 2>/dev/null; then
    while IFS= read -r -d '' component; do
        /usr/bin/codesign --force --sign - --preserve-metadata=entitlements,flags "$component"
    done < <(find "$engine" -depth \( \
        -type d \( -name '*.app' -o -name '*.framework' -o -name '*.xpc' -o -name '*.appex' \) -o \
        -type f \( -name '*.dylib' -o -name chrome_crashpad_handler -o -name app_mode_loader -o -name web_app_shortcut_copier \) \
        \) -print0)
    /usr/bin/codesign --verify --deep --strict "$engine"
fi
cp 'build/Clash Monitor.app/Contents/Resources/AppIcon.icns' "$app/Contents/Resources/"
/usr/bin/ditto Sources/ProxyPanel "$app/Contents/Resources/ProxyPanel"
cp build/AppIcon.iconset/icon_32x32.png "$app/Contents/Resources/ProxyPanel/icon.png"
if [[ -n "${CFC_MIHOMO_BUNDLE:-}" ]]; then
    mihomo="$app/Contents/Resources/Mihomo"
    mkdir -p "$mihomo"
    for asset in mihomo LICENSE SOURCE.txt geoip.dat geosite.dat Country.mmdb ASN.mmdb; do
        cp "$CFC_MIHOMO_BUNDLE/$asset" "$mihomo/$asset"
    done
    /usr/bin/lipo "$mihomo/mihomo" -verify_arch arm64
    /usr/bin/codesign --force --sign - "$mihomo/mihomo"
fi
/usr/bin/xcrun swiftc -sdk "$sdk" -O -target arm64-apple-macosx13.0 -D CHROMIUM_PREVIEW \
    Sources/DockLauncher.swift -o "$app/Contents/MacOS/ClashChromium" -framework AppKit
/usr/bin/python3 - "$app/Contents/Info.plist" <<'PY'
import plistlib
import sys

with open(sys.argv[1], 'wb') as file:
    plistlib.dump(dict(CFBundleIdentifier='local.clashforclaude.chromium-entry',
                        CFBundleName='Clash Chromium', CFBundleExecutable='ClashChromium',
                        CFBundlePackageType='APPL', CFBundleIconFile='AppIcon',
                        CFBundleShortVersionString='0.4.0', CFBundleVersion='4',
                        LSMinimumSystemVersion='13.0', LSUIElement=True), file)
PY
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
/bin/rm -rf 'build/Clash Chromium.app'
/bin/mv "$app" 'build/Clash Chromium.app'
printf '%s\n' "$PWD/build/Clash Chromium.app"
