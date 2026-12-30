#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
SDK="$(/bin/bash scripts/macos-sdk.sh)"
export SDKROOT="$SDK" MACOSX_DEPLOYMENT_TARGET=13.0
CARGO="${CARGO:-$(command -v cargo 2>/dev/null || echo "$HOME/.cargo/bin/cargo")}"

if [ "${CFC_CM_CORE_ONLY:-}" = 1 ] && [ -n "${CFC_MIHOMO_DIR:-}" ]; then
  echo "ERROR: CFC_CM_CORE_ONLY=1 cannot be combined with CFC_MIHOMO_DIR." >&2
  exit 1
fi
if [ "${CFC_PUBLIC_RELEASE:-}" = 1 ]; then
  # Public builds contain only the gateway suite and never import local applications.
  unset CFC_CHROMIUM_APP CFC_MIHOMO_BUNDLE CARGO_TARGET_DIR RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CFLAGS
  if [ -z "${CFC_MIHOMO_DIR:-}" ] && [ "${CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV:-}" != 1 ] && [ "${CFC_CM_CORE_ONLY:-}" != 1 ]; then
    echo "ERROR: CFC_PUBLIC_RELEASE=1 requires CFC_MIHOMO_DIR with finalized scripts/mihomo-pin.json and root LICENSE (Gate 0 / Gate 1)." >&2
    echo "       For unsigned pre-pin M4 dry runs only, set CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV=1." >&2
    exit 1
  fi
fi
# Always compute CM_MIHOMO_SHA256 fresh from CFC_MIHOMO_DIR (never inherit ambient shell env).
unset CM_MIHOMO_SHA256

# Always remap local build paths so neither local nor public bundles leak $HOME or /Users/.
REMAP_RUSTFLAGS="--remap-path-prefix=$HOME=/build/home"$'\x1f'"--remap-path-prefix=$PWD=/build/source"
if [ -n "${CARGO_HOME:-}" ]; then
  CARGO_HOME_CLEAN="${CARGO_HOME%/}"
  REMAP_RUSTFLAGS="${REMAP_RUSTFLAGS}"$'\x1f'"--remap-path-prefix=${CARGO_HOME_CLEAN}=/build/cargo"
  if [[ "$CARGO_HOME_CLEAN" == /var/* ]]; then
    REMAP_RUSTFLAGS="${REMAP_RUSTFLAGS}"$'\x1f'"--remap-path-prefix=/private${CARGO_HOME_CLEAN}=/build/cargo"
  fi
fi
if [ -n "${TMPDIR:-}" ]; then
  TMP_CLEAN="${TMPDIR%/}"
  REMAP_RUSTFLAGS="${REMAP_RUSTFLAGS}"$'\x1f'"--remap-path-prefix=${TMP_CLEAN}=/build/tmp"
  if [[ "$TMP_CLEAN" == /var/* ]]; then
    REMAP_RUSTFLAGS="${REMAP_RUSTFLAGS}"$'\x1f'"--remap-path-prefix=/private${TMP_CLEAN}=/build/tmp"
  fi
fi
if [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
  export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}"$'\x1f'"${REMAP_RUSTFLAGS}"
else
  unset RUSTFLAGS
  export CARGO_ENCODED_RUSTFLAGS="${REMAP_RUSTFLAGS}"
fi

CLANG_PREFIX_FLAGS=(
  "-fdebug-prefix-map=$HOME=/build/home"
  "-fdebug-prefix-map=$PWD=/build/source"
  "-ffile-prefix-map=$HOME=/build/home"
  "-ffile-prefix-map=$PWD=/build/source"
)
SWIFT_PREFIX_FLAGS=(
  -file-prefix-map "$HOME=/build/home"
  -file-prefix-map "$PWD=/build/source"
)
export CFLAGS="${CFLAGS:+$CFLAGS }-fdebug-prefix-map=$HOME=/build/home -fdebug-prefix-map=$PWD=/build/source -ffile-prefix-map=$HOME=/build/home -ffile-prefix-map=$PWD=/build/source"

/usr/bin/python3 - <<'CLEAN'
import pathlib, shutil
for name in ('Clash Monitor.app', 'Clash Monitor Checks.app', 'Claude Gateway.app'):
    path = pathlib.Path('build') / name
    if path.exists():
        shutil.rmtree(path)
cm_server = pathlib.Path('build/cm-server')
if cm_server.is_symlink() or cm_server.is_file():
    cm_server.unlink()
elif cm_server.is_dir():
    shutil.rmtree(cm_server)
CLEAN

APP="$PWD/build/Clash Monitor.app"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks"

if [ -n "${CFC_MIHOMO_DIR:-}" ]; then
  if [ ! -f LICENSE ] || [ -L LICENSE ] || [ ! -s LICENSE ]; then
    echo "ERROR: Root LICENSE file is required when bundling GPLv3 Mihomo (Gate 0)." >&2
    exit 1
  fi
  # Stage and separately codesign Contents/Helpers/mihomo (Apple TN2206) before
  # compiling helper-rs so cm-helper pins the exact signed Mach-O SHA-256.
  CM_MIHOMO_SHA256="$(/usr/bin/python3 - "$CFC_MIHOMO_DIR" "$APP" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

mihomo_dir = Path(sys.argv[1])
app = Path(sys.argv[2])
if mihomo_dir.is_symlink() or not mihomo_dir.is_dir():
    raise ValueError(f'CFC_MIHOMO_DIR must be a non-symlink directory: {mihomo_dir}')

pin_path = Path('scripts/mihomo-pin.json')
if pin_path.is_symlink() or not pin_path.is_file():
    raise ValueError('Missing scripts/mihomo-pin.json')
pin = json.loads(pin_path.read_text(encoding='utf-8'))

status = pin.get('status')
if not isinstance(status, str) or not status.strip() or status.strip().lower().startswith('pending'):
    raise ValueError(f'scripts/mihomo-pin.json is not finalized (status={status!r})')

upstream_pin = pin.get('upstream') or {}
tag = upstream_pin.get('tag')
commit_sha = upstream_pin.get('commit_sha')
if not isinstance(tag, str) or not tag.strip():
    raise ValueError('scripts/mihomo-pin.json missing upstream.tag')
if not isinstance(commit_sha, str) or not re.fullmatch(r'[0-9a-f]{40}', commit_sha):
    raise ValueError(f'scripts/mihomo-pin.json invalid upstream.commit_sha: {commit_sha!r}')

binary_pin = pin.get('binary') or {}
pinned_unsigned = binary_pin.get('unsigned_sha256')
pinned_signed = binary_pin.get('signed_sha256')
if not isinstance(pinned_unsigned, str) or not re.fullmatch(r'[0-9a-f]{64}', pinned_unsigned):
    raise ValueError(f'scripts/mihomo-pin.json invalid binary.unsigned_sha256: {pinned_unsigned!r}')
if not isinstance(pinned_signed, str) or not re.fullmatch(r'[0-9a-f]{64}', pinned_signed):
    raise ValueError(f'scripts/mihomo-pin.json invalid binary.signed_sha256: {pinned_signed!r}')

gpl_pin = pin.get('gplv3_section_6') or {}
tar_pin = gpl_pin.get('corresponding_source_tarball') or {}
tar_name = tar_pin.get('filename')
tar_sha = tar_pin.get('sha256')
tar_size = tar_pin.get('size_bytes')
if not isinstance(tar_name, str) or not re.fullmatch(r'mihomo-[A-Za-z0-9._+-]+-corresponding-source\.tar\.gz', tar_name):
    raise ValueError(f'scripts/mihomo-pin.json invalid corresponding_source_tarball.filename: {tar_name!r}')
if not isinstance(tar_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', tar_sha):
    raise ValueError(f'scripts/mihomo-pin.json invalid corresponding_source_tarball.sha256: {tar_sha!r}')
if not isinstance(tar_size, int) or isinstance(tar_size, bool) or tar_size <= 0:
    raise ValueError(f'scripts/mihomo-pin.json invalid corresponding_source_tarball.size_bytes: {tar_size!r}')

required_notices = ('LICENSE', 'MIHOMO-SOURCE.txt', 'MIHOMO-THIRD-PARTY-NOTICES.txt')
notice_files = list(gpl_pin.get('bundle_notice_files') or required_notices)
if not set(required_notices).issubset(notice_files):
    raise ValueError(f'bundle_notice_files missing required notices: {notice_files}')

src_bin = mihomo_dir / 'mihomo'
if src_bin.is_symlink() or not src_bin.is_file():
    raise ValueError(f'Missing regular mihomo binary in {mihomo_dir}')
if src_bin.lstat().st_mode & 0o7000:
    raise ValueError('mihomo binary must not have setuid/setgid/sticky bits')
archs = subprocess.check_output(['/usr/bin/lipo', '-archs', str(src_bin)], text=True).strip()
if archs != 'arm64':
    raise ValueError(f'Expected arm64 mihomo binary, got {archs!r}')
file_desc = subprocess.check_output(['/usr/bin/file', '-b', str(src_bin)], text=True).strip()
if 'Mach-O 64-bit executable arm64' not in file_desc:
    raise ValueError(f'Expected arm64 Mach-O executable for mihomo, got {file_desc!r}')
if (pin.get('build') or {}).get('cgo_enabled') == 0:
    otool_out = subprocess.check_output(['/usr/bin/otool', '-L', str(src_bin)], text=True)
    for line in otool_out.splitlines()[1:]:
        dep = line.strip().split(' (', 1)[0]
        if dep and not dep.startswith(('/usr/lib/', '/System/Library/')):
            raise ValueError(f'Non-system dynamic dependency in cgo_enabled=0 mihomo: {dep}')

src_bytes = src_bin.read_bytes()
if not src_bytes:
    raise ValueError('mihomo binary is empty')
input_sha256 = hashlib.sha256(src_bytes).hexdigest()
if input_sha256 not in (pinned_unsigned, pinned_signed):
    raise ValueError(
        f'mihomo SHA-256 mismatch against scripts/mihomo-pin.json: {input_sha256}'
    )

helpers_dir = app / 'Contents/Helpers'
helpers_dir.mkdir(parents=True, exist_ok=True)
dst_bin = helpers_dir / 'mihomo'
shutil.copyfile(src_bin, dst_bin)
dst_bin.chmod(0o755)
subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', str(dst_bin)], check=True, stdout=subprocess.DEVNULL)
subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(dst_bin)], check=True, stdout=subprocess.DEVNULL)

signed_bytes = dst_bin.read_bytes()
signed_sha256 = hashlib.sha256(signed_bytes).hexdigest()
if signed_sha256 != pinned_signed:
    raise ValueError(
        f'Signed mihomo SHA-256 mismatch against scripts/mihomo-pin.json: {signed_sha256}'
    )

forbidden = (os.fsencode(Path.home()) + b'/', b'/Users/', b'/private/var/folders/')
if any(token in signed_bytes for token in forbidden):
    raise ValueError('Build machine path leak detected in mihomo binary')

notices_dir = app / 'Contents/Resources/Mihomo'
notices_dir.mkdir(parents=True, exist_ok=True)
for name in notice_files:
    src_notice = mihomo_dir / name
    if src_notice.is_symlink() or not src_notice.is_file():
        raise ValueError(f'Missing Mihomo GPLv3 notice file: {name}')
    if src_notice.lstat().st_mode & 0o7000:
        raise ValueError(f'Mihomo notice file has unsafe mode bits: {name}')
    notice_bytes = src_notice.read_bytes()
    if not notice_bytes:
        raise ValueError(f'Empty Mihomo notice file: {name}')
    if name == 'LICENSE' and (b'GNU GENERAL PUBLIC LICENSE' not in notice_bytes or b'Version 3' not in notice_bytes):
        raise ValueError('Mihomo LICENSE notice does not contain GPLv3 text')
    if any(token in notice_bytes for token in forbidden):
        raise ValueError(f'Build machine path leak detected in Mihomo notice: {name}')
    dst_notice = notices_dir / name
    shutil.copyfile(src_notice, dst_notice)
    dst_notice.chmod(0o644)

print(signed_sha256)
PY
  )"
  if [[ ! "$CM_MIHOMO_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: Invalid CM_MIHOMO_SHA256 computed: $CM_MIHOMO_SHA256" >&2
    exit 1
  fi
  export CM_MIHOMO_SHA256
fi

"$CARGO" build --release --locked --offline --manifest-path checks-rs/Cargo.toml
"$CARGO" build --release --locked --offline --manifest-path gateway-rs/Cargo.toml --bin cfc-gateway --bin cfc-cli
"$CARGO" build --release --locked --offline --manifest-path helper-rs/Cargo.toml
"$CARGO" build --release --locked --offline --manifest-path server-rs/Cargo.toml

CHECKS_BIN="${CARGO_TARGET_DIR:-checks-rs/target}/release/cfc-checks"
GATEWAY_BIN="${CARGO_TARGET_DIR:-gateway-rs/target}/release/cfc-gateway"
CLI_BIN="${CARGO_TARGET_DIR:-gateway-rs/target}/release/cfc-cli"
HELPER_BIN="${CARGO_TARGET_DIR:-helper-rs/target}/release/cm-helper"
SERVER_BIN="${CARGO_TARGET_DIR:-server-rs/target}/release/cm-server"

cp "$SERVER_BIN" "$PWD/build/cm-server"
chmod 0755 "$PWD/build/cm-server"
/usr/bin/codesign --force --sign - "$PWD/build/cm-server"

/usr/bin/xcrun clang -isysroot "$SDK" -O3 -Wall -Wextra -Werror -dynamiclib -target arm64-apple-macosx13.0 \
  "${CLANG_PREFIX_FLAGS[@]+"${CLANG_PREFIX_FLAGS[@]}"}" \
  -install_name @rpath/CMStatus.dylib Sources/status.c -o "$APP/Contents/Frameworks/CMStatus.dylib"
chmod 0755 "$APP/Contents/Frameworks/CMStatus.dylib"
/usr/bin/codesign --force --sign - "$APP/Contents/Frameworks/CMStatus.dylib"

/usr/bin/xcrun swiftc -sdk "$SDK" -parse-as-library -O -target arm64-apple-macosx13.0 \
  "${SWIFT_PREFIX_FLAGS[@]+"${SWIFT_PREFIX_FLAGS[@]}"}" \
  Sources/App.swift Sources/Setup.swift Sources/ChecksApp.swift Sources/ConsoleView.swift \
  Sources/ControlSocket.swift Sources/ProxyView.swift Sources/TrafficView.swift \
  Sources/SlotsAndHygieneView.swift \
  -o "$APP/Contents/MacOS/ClashForClaude" \
  -framework SwiftUI -framework AppKit -framework WebKit -framework Security -framework UniformTypeIdentifiers

for bin_src in "$GATEWAY_BIN" "$CHECKS_BIN" "$HELPER_BIN" "$CLI_BIN"; do
  bin_name="$(basename "$bin_src")"
  cp "$bin_src" "$APP/Contents/MacOS/$bin_name"
  chmod 0755 "$APP/Contents/MacOS/$bin_name"
  /usr/bin/codesign --force --sign - "$APP/Contents/MacOS/$bin_name"
done

if [ -n "${CFC_MIHOMO_DIR:-}" ]; then
  /usr/bin/python3 - "$APP/Contents/MacOS/cm-helper" "$APP/Contents/Helpers/mihomo" "$CM_MIHOMO_SHA256" <<'PY'
import hashlib, pathlib, sys
helper_path, mihomo_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
expected = sys.argv[3]
actual_mihomo = hashlib.sha256(mihomo_path.read_bytes()).hexdigest()
if actual_mihomo != expected:
    raise SystemExit(f'Staged mihomo SHA-256 mismatch: {actual_mihomo} != {expected}')
if expected.encode('ascii') not in helper_path.read_bytes():
    raise SystemExit(f'Compiled cm-helper does not embed pinned mihomo SHA-256: {expected}')
PY
fi

# 0.7.0 zero-Python packaging: omit all *.py files from Clash Monitor.app.
ditto Sources/ChecksWeb "$APP/Contents/Resources/ChecksWeb"
cp Sources/release_signers "Sources/Claude Code.command" "$APP/Contents/Resources/"
chmod 0644 "$APP/Contents/Resources/release_signers"
chmod 0755 "$APP/Contents/Resources/Claude Code.command"
if [ -f LICENSE ] && [ ! -L LICENSE ]; then
  mkdir -p "$APP/Contents/Resources/Licenses"
  cp LICENSE "$APP/Contents/Resources/Licenses/LICENSE"
  chmod 0644 "$APP/Contents/Resources/Licenses/LICENSE"
fi

/usr/bin/xcrun swiftc -sdk "$SDK" Sources/Icon.swift -o build/make-icon -framework AppKit
build/make-icon build/AppIcon.iconset
/usr/bin/iconutil -c icns build/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns"

/usr/bin/python3 - "$APP" <<'PY'
import pathlib, plistlib, sys
app = pathlib.Path(sys.argv[1])
leaks = [
    str(p.relative_to(app))
    for p in app.rglob('*')
    if p.suffix.lower() in {'.py', '.pyc', '.pyo'} or p.name == '__pycache__'
]
if leaks:
    raise SystemExit(f'Zero-Python build violation in Clash Monitor.app: {leaks}')
p = app / 'Contents/Info.plist'
with p.open('wb') as f:
    plistlib.dump(dict(
        CFBundleName='Clash Monitor',
        CFBundleDisplayName='Claude Monitor',
        CFBundleIdentifier='local.clashforclaude.app',
        CFBundleExecutable='ClashForClaude',
        CFBundlePackageType='APPL',
        CFBundleShortVersionString='0.7.0',
        CFBundleVersion='50',
        CFBundleIconFile='AppIcon',
        CFBundleURLTypes=[dict(CFBundleURLName='local.clashforclaude.launch', CFBundleURLSchemes=['clashforclaude'])],
        LSMinimumSystemVersion='13.0',
        NSHighResolutionCapable=True,
        NSPrincipalClass='NSApplication',
    ), f)
PY
/usr/bin/codesign --force --sign - "$APP"
echo "$APP"

DOCK_APP="$PWD/build/Claude Gateway.app"
mkdir -p "$DOCK_APP/Contents/MacOS" "$DOCK_APP/Contents/Resources"
/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 \
  "${SWIFT_PREFIX_FLAGS[@]+"${SWIFT_PREFIX_FLAGS[@]}"}" \
  Sources/DockLauncher.swift -o "$DOCK_APP/Contents/MacOS/ClaudeGateway" -framework AppKit
/usr/bin/python3 - "$DOCK_APP" <<'PY'
import os, pathlib, plistlib, shutil, sys
app = pathlib.Path(sys.argv[1])
icon = 'AppIcon'
local_icons = [] if os.environ.get('CFC_PUBLIC_RELEASE') == '1' else [
    pathlib.Path('/Applications/Claude.app'),
    pathlib.Path.home() / 'Applications/Claude.app',
    pathlib.Path.home() / 'Downloads/Claude.app',
    pathlib.Path.home() / 'Applications/Claude Gateway.app',
]
for original in local_icons:
    if not original.exists():
        continue
    with (original / 'Contents/Info.plist').open('rb') as f:
        info = plistlib.load(f)
    filename = info.get('CFBundleIconFile', '')
    if filename and not filename.endswith('.icns'):
        filename += '.icns'
    source = original / 'Contents/Resources' / filename
    if filename and source.is_file():
        shutil.copy2(source, app / 'Contents/Resources/AppIcon.icns')
        break
else:
    shutil.copy2('build/Clash Monitor.app/Contents/Resources/AppIcon.icns', app / 'Contents/Resources/AppIcon.icns')
with (app / 'Contents/Info.plist').open('wb') as f:
    plistlib.dump(dict(
        CFBundleName='Claude Gateway',
        CFBundleDisplayName='Claude · 受保护入口',
        CFBundleIdentifier='local.clashforclaude.claude-entry',
        CFBundleExecutable='ClaudeGateway',
        CFBundlePackageType='APPL',
        CFBundleShortVersionString='0.7.0',
        CFBundleVersion='50',
        CFBundleIconFile=icon,
        LSUIElement=True,
        LSMinimumSystemVersion='13.0',
        NSHighResolutionCapable=True,
    ), f)
PY
/usr/bin/codesign --force --sign - "$DOCK_APP"
echo "$DOCK_APP"

/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 \
  "${SWIFT_PREFIX_FLAGS[@]+"${SWIFT_PREFIX_FLAGS[@]}"}" \
  Sources/DockInstall.swift -o build/install-dock -framework Foundation

CHECKS_APP="$PWD/build/Clash Monitor Checks.app"
mkdir -p "$CHECKS_APP/Contents/MacOS" "$CHECKS_APP/Contents/Resources"
/usr/bin/xcrun swiftc -sdk "$SDK" -O -target arm64-apple-macosx13.0 \
  "${SWIFT_PREFIX_FLAGS[@]+"${SWIFT_PREFIX_FLAGS[@]}"}" \
  Sources/ChecksLauncher.swift -o "$CHECKS_APP/Contents/MacOS/ClashForClaudeChecks" \
  -framework SwiftUI -framework AppKit -framework WebKit -framework Network
cp "$APP/Contents/Resources/AppIcon.icns" "$CHECKS_APP/Contents/Resources/AppIcon.icns"
/usr/bin/python3 - "$CHECKS_APP" <<'PY'
import pathlib, plistlib, sys
p = pathlib.Path(sys.argv[1]) / 'Contents/Info.plist'
with p.open('wb') as f:
    plistlib.dump(dict(
        CFBundleName='Clash Monitor Checks',
        CFBundleDisplayName='Claude Monitor · 完整检测',
        CFBundleIdentifier='local.clashforclaude.checks',
        CFBundleExecutable='ClashForClaudeChecks',
        CFBundlePackageType='APPL',
        CFBundleShortVersionString='0.7.0',
        CFBundleVersion='50',
        CFBundleIconFile='AppIcon',
        CFBundleURLTypes=[dict(CFBundleURLName='local.clashforclaude.checks.gateway', CFBundleURLSchemes=['clashforclaude-checks'])],
        LSUIElement=True,
        LSMinimumSystemVersion='13.0',
        NSHighResolutionCapable=True,
        NSPrincipalClass='NSApplication',
    ), f)
PY
/usr/bin/codesign --force --sign - "$CHECKS_APP"
echo "$CHECKS_APP"

for bundle in "$APP" "$DOCK_APP" "$CHECKS_APP"; do
  /usr/bin/codesign --verify --deep --strict "$bundle"
done
/usr/bin/codesign --verify --deep --strict "$PWD/build/cm-server"

/usr/bin/python3 - "$APP" "$DOCK_APP" "$CHECKS_APP" "$PWD/build/cm-server" <<'PY'
import os, pathlib, sys
for raw in sys.argv[1:4]:
    bundle = pathlib.Path(raw)
    leaks = [
        str(p.relative_to(bundle))
        for p in bundle.rglob('*')
        if p.suffix.lower() in {'.py', '.pyc', '.pyo'} or p.name == '__pycache__'
    ]
    if leaks:
        raise SystemExit(f'Zero-Python build violation in {bundle.name}: {leaks}')
main_bin = pathlib.Path(sys.argv[1]) / 'Contents/MacOS/ClashForClaude'
if b'/usr/bin/python3' in main_bin.read_bytes():
    raise SystemExit('Zero-Python build violation: ClashForClaude embeds /usr/bin/python3')
server_bin = pathlib.Path(sys.argv[4])
server_bytes = server_bin.read_bytes()
for token in (os.fsencode(pathlib.Path.home()) + b'/', b'/Users/', b'/private/var/folders/'):
    if token in server_bytes:
        raise SystemExit(
            f'Build machine path leak ({token.decode("ascii", "replace")}) in {server_bin.name}'
        )
PY

if [ -n "${CFC_CHROMIUM_APP:-}" ]; then
    bash scripts/package-chromium.sh "$CFC_CHROMIUM_APP" "$SDK"
fi
