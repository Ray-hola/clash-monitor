"""M4 bundle contract and 0.6.2 -> 0.7.0 handoff verification tests.

Verifies the built `build/*.app` bundles against the 0.7.0 zero-Python,
display-name, arm64 Mach-O signing, home-path hygiene, `Claude Code.command`,
and 0.6.2 updater handoff replay requirements.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
BUILD_DIR = ROOT / 'build'
SCRIPTS_DIR = ROOT / 'scripts'
sys.path.insert(0, str(SCRIPTS_DIR))

import monitor_retention as retention  # noqa: E402

TARGET_VERSION = '0.7.0'
EXPECTED_DISPLAY_NAMES = {
    'Clash Monitor.app': 'Claude Monitor',
    'Clash Monitor Checks.app': 'Claude Monitor · 完整检测',
    'Claude Gateway.app': 'Claude · 受保护入口',
}
MACHO_MAGICS = (
    b'\xfe\xed\xfa\xce',
    b'\xce\xfa\xed\xfe',
    b'\xfe\xed\xfa\xcf',
    b'\xcf\xfa\xed\xfe',
    b'\xca\xfe\xba\xbe',
    b'\xbe\xba\xfe\xca',
)
PYTHON_SUFFIXES = {'.py', '.pyc', '.pyo'}
FORBIDDEN_PATH_TOKENS = (b'/Users/', b'/private/var/folders/')
NATIVE_BINARIES = ('cfc-gateway', 'cfc-checks', 'cm-helper', 'cfc-cli')
REQUIRED_CHECKS_WEB = ('index.html', 'checks.js', 'checks.css', 'targets.json')


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f'Unable to load module spec from {path}')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _built_apps() -> list[Path]:
    """Return sorted `.app` bundles under `build/` and ensure core apps exist."""
    if not BUILD_DIR.is_dir():
        raise AssertionError(f'Missing build directory: {BUILD_DIR}')
    apps = sorted(p for p in BUILD_DIR.glob('*.app') if p.is_dir())
    names = {p.name for p in apps}
    missing = set(retention.APPS) - names
    if missing:
        raise AssertionError(f'Missing required built app bundles in {BUILD_DIR}: {sorted(missing)}')
    return apps


def _is_macho(path: Path) -> bool:
    """Return True if `path` is a Mach-O binary or dylib."""
    with path.open('rb') as handle:
        head = handle.read(4)
    if head not in MACHO_MAGICS:
        return False
    desc = subprocess.check_output(['/usr/bin/file', '-b', str(path)], text=True, timeout=15)
    return 'Mach-O' in desc


def _run_checked(args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a command and fail with stdout/stderr diagnostics if non-zero."""
    result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise AssertionError(
            f'Command failed ({result.returncode}): {args}\n'
            f'stdout: {result.stdout.strip()}\nstderr: {result.stderr.strip()}'
        )
    return result


class M4BundleAnd070Tests(unittest.TestCase):
    def test_bundle_metadata_display_names_and_070_version(self) -> None:
        apps = _built_apps()
        self.assertEqual(retention.signed_version(BUILD_DIR), TARGET_VERSION)
        bundle_versions: set[str] = set()

        for app in apps:
            info_path = app / 'Contents/Info.plist'
            self.assertTrue(info_path.is_file(), f'Missing Info.plist in {app.name}')
            info = plistlib.loads(info_path.read_bytes())
            self.assertEqual(
                info.get('CFBundleShortVersionString'),
                TARGET_VERSION,
                f'{app.name} CFBundleShortVersionString mismatch',
            )
            bundle_ver = str(info.get('CFBundleVersion', ''))
            self.assertRegex(bundle_ver, r'^[0-9]+$', f'{app.name} invalid CFBundleVersion: {bundle_ver!r}')
            bundle_versions.add(bundle_ver)
            if app.name in EXPECTED_DISPLAY_NAMES:
                self.assertEqual(
                    info.get('CFBundleDisplayName'),
                    EXPECTED_DISPLAY_NAMES[app.name],
                    f'{app.name} CFBundleDisplayName mismatch',
                )
            if app.name in retention.APPS:
                expected_id, expected_exe = retention.APPS[app.name]
                self.assertEqual(info.get('CFBundleIdentifier'), expected_id)
                self.assertEqual(info.get('CFBundleExecutable'), expected_exe)
        self.assertEqual(len(bundle_versions), 1, f'Mismatched CFBundleVersion across apps: {bundle_versions}')

    def test_zero_python_files_and_no_symlinks_in_built_apps(self) -> None:
        for app in _built_apps():
            py_files: list[str] = []
            pycache_dirs: list[str] = []
            symlinks: list[str] = []
            for item in sorted(app.rglob('*')):
                rel = str(item.relative_to(app))
                if item.is_symlink():
                    symlinks.append(rel)
                    continue
                if item.is_dir() and item.name == '__pycache__':
                    pycache_dirs.append(rel)
                    continue
                if item.is_file() and item.suffix.lower() in PYTHON_SUFFIXES:
                    py_files.append(rel)
            self.assertEqual(py_files, [], f'{app.name} contains Python files: {py_files}')
            self.assertEqual(pycache_dirs, [], f'{app.name} contains __pycache__: {pycache_dirs}')
            self.assertEqual(symlinks, [], f'{app.name} contains symlinks: {symlinks}')

    def test_native_macho_arm64_binaries_and_strict_codesign(self) -> None:
        for app in _built_apps():
            _run_checked(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)])

            info = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
            main_exe = app / 'Contents/MacOS' / info['CFBundleExecutable']
            self.assertTrue(main_exe.is_file(), f'Missing main executable: {main_exe}')

            machos = [
                item for item in sorted(app.rglob('*'))
                if item.is_file() and not item.is_symlink() and _is_macho(item)
            ]
            self.assertIn(main_exe, machos, f'Main executable is not Mach-O: {main_exe}')
            for binary in machos:
                rel = f'{app.name}/{binary.relative_to(app)}'
                archs = _run_checked(['/usr/bin/lipo', '-archs', str(binary)]).stdout.strip()
                self.assertEqual(archs, 'arm64', f'{rel} has non-arm64 archs: {archs!r}')
                self.assertTrue(os.access(binary, os.X_OK), f'{rel} missing executable permission')
                _run_checked(['/usr/bin/codesign', '--verify', '--strict', str(binary)])

            if app.name == 'Clash Monitor.app':
                for bin_name in NATIVE_BINARIES:
                    native_bin = app / 'Contents/MacOS' / bin_name
                    self.assertTrue(native_bin.is_file() and not native_bin.is_symlink(), f'Missing {bin_name}')
                    self.assertIn(native_bin, machos, f'{bin_name} is not arm64 Mach-O')
                dylib = app / 'Contents/Frameworks/CMStatus.dylib'
                self.assertTrue(dylib.is_file() and not dylib.is_symlink(), 'Missing CMStatus.dylib')
                self.assertIn(dylib, machos, 'CMStatus.dylib is not arm64 Mach-O')
                resources = app / 'Contents/Resources'
                for res_name in ('release_signers', 'Claude Code.command', 'AppIcon.icns'):
                    res = resources / res_name
                    self.assertTrue(res.is_file() and not res.is_symlink(), f'Missing resource: {res_name}')
                for web_name in REQUIRED_CHECKS_WEB:
                    web = resources / 'ChecksWeb' / web_name
                    self.assertTrue(web.is_file() and not web.is_symlink(), f'Missing ChecksWeb/{web_name}')

    def test_zero_build_machine_home_path_leaks(self) -> None:
        for app in _built_apps():
            leaks: list[tuple[str, str]] = []
            python_exec_leaks: list[str] = []
            for item in sorted(app.rglob('*')):
                if not item.is_file() or item.is_symlink():
                    continue
                data = item.read_bytes()
                for token in FORBIDDEN_PATH_TOKENS:
                    if token in data:
                        leaks.append((str(item.relative_to(app)), token.decode('ascii')))
                if _is_macho(item) and b'/usr/bin/python3' in data:
                    python_exec_leaks.append(str(item.relative_to(app)))
            self.assertEqual(leaks, [], f'{app.name} leaked local build paths: {leaks}')
            self.assertEqual(
                python_exec_leaks,
                [],
                f'{app.name} Mach-O binaries embed /usr/bin/python3: {python_exec_leaks}',
            )

    def test_claude_code_command_is_zero_python(self) -> None:
        candidates = [
            ROOT / 'Sources/Claude Code.command',
            BUILD_DIR / 'Clash Monitor.app/Contents/Resources/Claude Code.command',
        ]
        for script in candidates:
            self.assertTrue(script.is_file() and not script.is_symlink(), f'Missing script: {script}')
            self.assertTrue(os.access(script, os.X_OK), f'Not executable: {script}')
            text = script.read_text(encoding='utf-8')
            first_line = text.splitlines()[0].strip() if text.splitlines() else ''
            self.assertTrue(
                first_line.startswith('#!/bin/sh') or first_line.startswith('#!/usr/bin/env sh'),
                f'{script} must use POSIX sh shebang, got: {first_line!r}',
            )
            self.assertNotRegex(text, re.compile(r'python', re.IGNORECASE), f'{script} references Python')
            self.assertNotRegex(text, re.compile(r'\.py\b'), f'{script} references .py file')
            self.assertIn('cfc-cli', text, f'{script} must forward to native cfc-cli')
            _run_checked(['/bin/sh', '-n', str(script)])

    def test_verify_062_handoff_script_passes_cleanly(self) -> None:
        script = SCRIPTS_DIR / 'verify-062-handoff.py'
        self.assertTrue(script.is_file(), f'Missing verifier script: {script}')
        proc = subprocess.run(
            [sys.executable, '-IB', str(script), '--json'],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f'verify-062-handoff.py failed ({proc.returncode}):\nstdout: {proc.stdout}\nstderr: {proc.stderr}',
        )
        report = json.loads(proc.stdout)
        self.assertTrue(report.get('ok'))
        self.assertEqual(report.get('zip_source'), 'packaged_from_build_unmodified')
        self.assertEqual(report['delivery']['manifest_lines'], 1)
        self.assertEqual(report['handoff']['unpacked_signed_version'], TARGET_VERSION)
        self.assertEqual(report['handoff']['staged_signed_version'], TARGET_VERSION)
        self.assertEqual(
            report['handoff']['fingerprint_keys_070'],
            ['CMStatus.dylib', 'Claude Code.command', 'cfc-checks', 'release_signers'],
        )
        self.assertTrue(report['handoff']['rollback_clean'])

    def test_release_mihomo_pin_and_gate0_license_fail_closed(self) -> None:
        release = _load_script_module('release_mod', SCRIPTS_DIR / 'release.py')
        import types
        # Official public releases MUST fail closed when --with-mihomo is omitted,
        # and --sign MUST reject --allow-without-mihomo.
        with self.assertRaisesRegex(ValueError, '--with-mihomo'):
            release._validate_release_cli_options(
                types.SimpleNamespace(with_mihomo=None, sign=False, allow_without_mihomo=False)
            )
        with self.assertRaisesRegex(ValueError, 'Signed 0.7.0 public releases require --with-mihomo'):
            release._validate_release_cli_options(
                types.SimpleNamespace(with_mihomo=None, sign=True, allow_without_mihomo=True)
            )
        # Explicit unsigned pre-pin dry-run opt-out is permitted.
        release._validate_release_cli_options(
            types.SimpleNamespace(with_mihomo=None, sign=False, allow_without_mihomo=True, cm_core_only=False)
        )
        # Pure-Rust --cm-core-only releases (both unsigned and --sign) are permitted without Mihomo,
        # and combining --cm-core-only with --with-mihomo fails closed.
        release._validate_release_cli_options(
            types.SimpleNamespace(with_mihomo=None, sign=False, allow_without_mihomo=False, cm_core_only=True)
        )
        release._validate_release_cli_options(
            types.SimpleNamespace(with_mihomo=None, sign=True, allow_without_mihomo=False, cm_core_only=True)
        )
        with self.assertRaisesRegex(ValueError, '--cm-core-only cannot be combined with --with-mihomo'):
            release._validate_release_cli_options(
                types.SimpleNamespace(
                    with_mihomo=Path('/tmp/mihomo'),
                    sign=False,
                    allow_without_mihomo=False,
                    cm_core_only=True,
                )
            )

        # build.sh rejects combining CFC_CM_CORE_ONLY=1 with CFC_MIHOMO_DIR immediately.
        conflict_env = dict(os.environ, CFC_CM_CORE_ONLY='1', CFC_MIHOMO_DIR='/tmp/nonexistent-mihomo')
        conflict_proc = subprocess.run(
            ['/bin/bash', str(ROOT / 'build.sh')],
            cwd=ROOT,
            env=conflict_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(conflict_proc.returncode, 0)
        self.assertIn('CFC_CM_CORE_ONLY', conflict_proc.stderr)

        # build.sh with CFC_PUBLIC_RELEASE=1 and no CFC_MIHOMO_DIR MUST fail closed immediately.
        pub_env = dict(os.environ, CFC_PUBLIC_RELEASE='1')
        pub_env.pop('CFC_MIHOMO_DIR', None)
        pub_env.pop('CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV', None)
        pub_proc = subprocess.run(
            ['/bin/bash', str(ROOT / 'build.sh')],
            cwd=ROOT,
            env=pub_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertNotEqual(pub_proc.returncode, 0, 'CFC_PUBLIC_RELEASE=1 without CFC_MIHOMO_DIR must fail closed')
        self.assertIn('CFC_MIHOMO_DIR', pub_proc.stderr)

        pin = release._load_mihomo_pin(ROOT, required=True)
        self.assertEqual(pin.get('status'), 'pending_offline_pin_verification')
        with self.assertRaisesRegex(ValueError, 'not finalized'):
            release._validate_finalized_mihomo_pin(pin)

        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp_str:
            tmp = Path(tmp_str)
            src_root = tmp / 'src'
            src_root.mkdir()
            assets_dir = tmp / 'mihomo-assets'
            assets_dir.mkdir()
            # Gate 0: missing root LICENSE must fail closed before bundling Mihomo.
            with self.assertRaisesRegex(ValueError, 'Gate 0'):
                release.prepare_mihomo_assets(src_root, assets_dir)

            # Even with a root LICENSE, pending mihomo-pin.json must fail closed.
            (src_root / 'LICENSE').write_text('GNU GENERAL PUBLIC LICENSE\nVersion 3\n', encoding='utf-8')
            (src_root / 'scripts').mkdir()
            (src_root / 'scripts/mihomo-pin.json').write_text(
                (SCRIPTS_DIR / 'mihomo-pin.json').read_text(encoding='utf-8'),
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, 'not finalized'):
                release.prepare_mihomo_assets(src_root, assets_dir)

            # Tar-slip symlink and empty vendor/ checks in corresponding source verifier.
            final_pin = {
                'status': 'verified',
                'upstream': {'tag': 'v1.0.0', 'commit_sha': 'a' * 40},
                'binary': {'unsigned_sha256': 'b' * 64, 'signed_sha256': 'c' * 64},
                'build': {'go_version': 'go1.23.0', 'forbidden_tags': ['with_gvisor']},
                'gplv3_section_6': {
                    'corresponding_source_tarball': {
                        'filename': 'mihomo-v1.0.0-aaaaaaa-corresponding-source.tar.gz',
                        'sha256': 'd' * 64,
                        'size_bytes': 123,
                    },
                    'bundle_notice_files': ['LICENSE', 'MIHOMO-SOURCE.txt', 'MIHOMO-THIRD-PARTY-NOTICES.txt'],
                },
            }
            slip_tar = tmp / 'slip.tar.gz'
            with tarfile.open(slip_tar, 'w:gz') as tf:
                sym = tarfile.TarInfo('mihomo/evil')
                sym.type = tarfile.SYMTYPE
                sym.linkname = '../../etc/passwd'
                tf.addfile(sym)
            with self.assertRaisesRegex(ValueError, 'link target'):
                release._verify_corresponding_source_tarball(slip_tar, final_pin)

            empty_vendor_tar = tmp / 'empty_vendor.tar.gz'
            with tarfile.open(empty_vendor_tar, 'w:gz') as tf:
                vdir = tarfile.TarInfo('mihomo/vendor')
                vdir.type = tarfile.DIRTYPE
                tf.addfile(vdir)
                for fname, payload in {
                    'mihomo/go.mod': b'module example.com/mihomo\n',
                    'mihomo/main.go': b'package main\nfunc main() {}\n',
                    'mihomo/LICENSE': b'GNU GENERAL PUBLIC LICENSE\nVersion 3\n',
                    'mihomo/MIHOMO-THIRD-PARTY-NOTICES.txt': b'notices\n',
                    'mihomo/build-mihomo.sh': b'#!/bin/sh\nCGO_ENABLED=0 go build -mod=vendor -trimpath .\n',
                    'mihomo/BUILD-INFO.json': json.dumps({
                        'tag': 'v1.0.0',
                        'commit_sha': 'a' * 40,
                        'unsigned_sha256': 'b' * 64,
                        'go_version': 'go1.23.0',
                        'build_tags': [],
                    }).encode('utf-8'),
                }.items():
                    ti = tarfile.TarInfo(fname)
                    ti.size = len(payload)
                    tf.addfile(ti, io.BytesIO(payload))
            with self.assertRaisesRegex(ValueError, 'vendor/'):
                release._verify_corresponding_source_tarball(empty_vendor_tar, final_pin)

    def test_verify_062_handoff_inspect_zip_rejects_pycache_geo_and_leaks(self) -> None:
        handoff_mod = _load_script_module('verify_062_handoff_mod', SCRIPTS_DIR / 'verify-062-handoff.py')
        prefix = handoff_mod.EXPECTED_PREFIX

        def make_zip(extra_entries: list[tuple[str, bytes, int]]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
                for top in handoff_mod.EXPECTED_TOP_LEVEL_FILES:
                    zf.writestr(f'{prefix}/{top}', b'ok\n')
                for app in handoff_mod.EXPECTED_APPS:
                    zi = zipfile.ZipInfo(f'{prefix}/{app}/')
                    zi.external_attr = (0o40755 << 16)
                    zf.writestr(zi, b'')
                cmd_zi = zipfile.ZipInfo(f'{prefix}/Clash Monitor.app/Contents/Resources/Claude Code.command')
                cmd_zi.external_attr = (0o100755 << 16)
                zf.writestr(cmd_zi, b'#!/bin/sh\nexec "$DIR/../MacOS/cfc-cli" "$@"\n')
                for name, data, mode in extra_entries:
                    zi = zipfile.ZipInfo(f'{prefix}/{name}')
                    zi.external_attr = (mode << 16)
                    zf.writestr(zi, data)
            return buf.getvalue()

        with self.assertRaisesRegex(AssertionError, '__pycache__'):
            handoff_mod.inspect_zip_contract(
                make_zip([('Clash Monitor.app/Contents/Resources/__pycache__/', b'', 0o40755)])
            )
        with self.assertRaisesRegex(AssertionError, 'Geo DB'):
            handoff_mod.inspect_zip_contract(
                make_zip([('Clash Monitor.app/Contents/Resources/Country.mmdb', b'stub', 0o100644)])
            )
        leaked_bytes = b'prefix ' + b'/Users/' + b'fixture/checkout'
        with self.assertRaisesRegex(AssertionError, 'path leaks'):
            handoff_mod.inspect_zip_contract(
                make_zip([('Clash Monitor.app/Contents/Resources/note.txt', leaked_bytes, 0o100644)])
            )

    def test_release_notices_live_all_manifests_and_cm_core_only_hygiene(self) -> None:
        release = _load_script_module('release_notices_mod', SCRIPTS_DIR / 'release.py')

        # Verify all 5 Rust manifests and CDLA-Permissive-2.0 (webpki-roots) are registered.
        self.assertIn('server-rs/Cargo.toml', release.RUST_MANIFESTS)
        self.assertIn('cm-proto/Cargo.toml', release.RUST_MANIFESTS)
        self.assertIn('gateway-rs/Cargo.toml', release.RUST_MANIFESTS)
        self.assertIn('helper-rs/Cargo.toml', release.RUST_MANIFESTS)
        self.assertIn('checks-rs/Cargo.toml', release.RUST_MANIFESTS)
        self.assertIn('CDLA-Permissive-2.0', release.GPLV3_COMPATIBLE_LICENSE_TOKENS)

        sdk = release._resolve_sdk(ROOT)
        with tempfile.TemporaryDirectory(dir='/private/tmp') as tmp_str:
            out_dir = Path(tmp_str)
            release.notices(ROOT, out_dir, mihomo=None, sdk=sdk)

            third_party = out_dir / 'Third-Party-Notices.txt'
            rust_notices = out_dir / 'Rust-Notices.html'
            self.assertTrue(third_party.is_file() and third_party.stat().st_size > 1024)
            self.assertTrue(rust_notices.is_file() and rust_notices.stat().st_size > 1024)

            notice_bytes = third_party.read_bytes()
            for token in FORBIDDEN_PATH_TOKENS:
                self.assertNotIn(token, notice_bytes, f'Path leak {token!r} in Third-Party-Notices.txt')

            notice_text = notice_bytes.decode('utf-8')
            self.assertIn('webpki-roots v', notice_text)
            self.assertIn('CDLA-Permissive-2.0', notice_text)
            self.assertNotIn('GPL-3.0-only', notice_text)
            # First-party workspace / path crates must NOT appear as third-party sections.
            for first_party in ('cm-proto v', 'cfc-gateway v', 'cm-helper v', 'cfc-checks v', 'cm-server v'):
                self.assertNotIn(f'\n{first_party}', '\n' + notice_text)

        # Verify build.sh P2-3 hygiene checks and existing build/cm-server artifact.
        build_sh = (ROOT / 'build.sh').read_text(encoding='utf-8')
        self.assertIn('build/cm-server', build_sh)
        self.assertIn('--remap-path-prefix=${CARGO_HOME_CLEAN}=/build/cargo', build_sh)
        self.assertIn('/usr/bin/codesign --verify --deep --strict "$PWD/build/cm-server"', build_sh)

        cm_server = BUILD_DIR / 'cm-server'
        if cm_server.is_file() and not cm_server.is_symlink():
            _run_checked(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(cm_server)])
            server_bytes = cm_server.read_bytes()
            for token in FORBIDDEN_PATH_TOKENS:
                self.assertNotIn(token, server_bytes, f'Path leak {token!r} in build/cm-server')


if __name__ == '__main__':
    unittest.main()
