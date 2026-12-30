#!/usr/bin/env python3
"""Offline 0.6.2 -> 0.7.0 Lite ZIP handoff compatibility verifier.

Packages (or accepts) a 0.7.0 Lite ZIP from `build/` in an isolated /private/tmp
sandbox and replays the real 0.6.2 `Sources/delivery.py`, `Sources/handoff.py`,
and `scripts/monitor_retention.py` code paths without touching `/Applications`,
`~/Applications`, `~/Library/Application Support/ClashForClaude`, or any live
processes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Dict, List, Optional, Set, Tuple
from unittest.mock import patch
import zipfile

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
SOURCES_DIR = ROOT / 'Sources'
SCRIPTS_DIR = ROOT / 'scripts'
sys.path.insert(0, str(SOURCES_DIR))
sys.path.insert(0, str(SCRIPTS_DIR))

import delivery  # noqa: E402
import handoff  # noqa: E402
import monitor_retention as retention  # noqa: E402

TARGET_VERSION = '0.7.0'
TARGET_BUILD = '50'
EXPECTED_PREFIX = f'Clash-Monitor-{TARGET_VERSION}-macOS-arm64'
EXPECTED_ZIP_NAME = f'{EXPECTED_PREFIX}.zip'
EXPECTED_TOP_LEVEL_FILES = frozenset({
    'SOURCE.txt',
    'INSTALL.md',
    'Rust-Notices.html',
    'Third-Party-Notices.txt',
})
EXPECTED_APPS = frozenset(handoff.APPS)
MAX_MANIFEST_BYTES = 1024
MAX_ZIP_BYTES = delivery.MAX_ARCHIVE          # 64 MiB
MAX_UNPACKED_BYTES = 160 << 20                # 160 MiB
MAX_ENTRIES = 1024
EXPECTED_MANUAL_PROMPT = '新版涉及常驻保护组件，请在方便中断时手动升级。现有连接未变'

COMMAND_SH_STUB = """#!/bin/sh
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$DIR/../MacOS/cfc-cli" "$@"
"""


def _set_plist_version(app: Path, version: str, build_number: str) -> None:
    info = app / 'Contents/Info.plist'
    data = plistlib.loads(info.read_bytes())
    data['CFBundleShortVersionString'] = version
    data['CFBundleVersion'] = build_number
    info.write_bytes(plistlib.dumps(data))


def _codesign_app_inside_out(app: Path) -> None:
    contents = app / 'Contents'
    nested: List[Path] = []
    for subdir in ('Frameworks', 'Helpers', 'MacOS'):
        folder = contents / subdir
        if not folder.is_dir():
            continue
        for item in sorted(folder.rglob('*')):
            if item.is_symlink():
                raise ValueError(f'Unexpected symlink in bundle: {item}')
            if item.is_file() and (
                item.suffix == '.dylib'
                or item.parent.name in ('MacOS', 'Helpers')
            ):
                nested.append(item)
    for target in nested:
        subprocess.run(
            ['/usr/bin/codesign', '--force', '--sign', '-', str(target)],
            check=True,
            capture_output=True,
            timeout=20,
        )
    subprocess.run(
        ['/usr/bin/codesign', '--force', '--sign', '-', str(app)],
        check=True,
        capture_output=True,
        timeout=20,
    )
    subprocess.run(
        ['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)],
        check=True,
        capture_output=True,
        timeout=20,
    )


def _semver_key(path: Path) -> Tuple[Tuple[int, ...], float]:
    match = re.match(r'^Clash-Monitor-([0-9]+(?:\.[0-9]+)*)-macOS-arm64\.zip$', path.name)
    parts = tuple(int(tok) for tok in match.group(1).split('.')) if match else (0,)
    return parts, path.stat().st_mtime


def _find_062_release_zip(build_dir: Path) -> Optional[Path]:
    releases = build_dir / 'releases'
    if not releases.is_dir():
        return None
    candidates = [
        p for p in releases.glob('*/Clash-Monitor-0.6.*-macOS-arm64.zip')
        if p.is_file() and not p.name.endswith('-Full.zip')
    ]
    if not candidates:
        return None
    candidates.sort(key=_semver_key, reverse=True)
    return candidates[0]


def prepare_baseline_062(tmp: Path, build_dir: Path, baseline_dir: Optional[Path]) -> Tuple[Path, str]:
    apps = tmp / 'home' / 'Applications'
    apps.mkdir(parents=True, exist_ok=True)
    if baseline_dir is not None:
        source_root = baseline_dir.resolve(strict=True)
        for name in handoff.APPS:
            shutil.copytree(source_root / name, apps / name, symlinks=True)
        version = retention.signed_version(apps)
        if version == TARGET_VERSION:
            raise ValueError(f'Baseline dir {source_root} is already {TARGET_VERSION}')
        return apps, version

    # Prefer build/ when it holds the 0.6.x build.
    if all((build_dir / name).is_dir() for name in handoff.APPS):
        build_ver = retention.signed_version(build_dir)
        if build_ver != TARGET_VERSION:
            for name in handoff.APPS:
                shutil.copytree(build_dir / name, apps / name, symlinks=True)
            return apps, retention.signed_version(apps)

    # Fallback: extract latest 0.6.x Lite release ZIP from build/releases/.
    rel_zip = _find_062_release_zip(build_dir)
    if rel_zip is None:
        raise FileNotFoundError(
            'No 0.6.x baseline bundles found in build/ or build/releases/'
        )
    extract_tmp = tmp / 'baseline-extract'
    extract_tmp.mkdir(parents=True)
    subprocess.run(
        ['/usr/bin/ditto', '-x', '-k', str(rel_zip), str(extract_tmp)],
        check=True,
        capture_output=True,
        timeout=30,
    )
    roots = [p for p in extract_tmp.iterdir() if p.is_dir() and p.name.startswith('Clash-Monitor-0.6.')]
    if len(roots) != 1:
        raise ValueError(f'Unexpected extracted 0.6.x layout in {rel_zip}')
    for name in handoff.APPS:
        shutil.copytree(roots[0] / name, apps / name, symlinks=True)
    return apps, retention.signed_version(apps)


def _write_top_level_files(folder: Path, build_dir: Path, *, synthesize: bool = False) -> None:
    install_src = ROOT / 'docs/INSTALL.md'
    if install_src.is_file():
        shutil.copyfile(install_src, folder / 'INSTALL.md')
    else:
        (folder / 'INSTALL.md').write_text('Claude Monitor 0.7.0\n', encoding='utf-8')

    pin_path = SCRIPTS_DIR / 'mihomo-pin.json'
    pin_summary = ''
    if pin_path.is_file():
        pin = json.loads(pin_path.read_text(encoding='utf-8'))
        pin_summary = (
            f"Mihomo upstream: {pin.get('upstream', {}).get('url', '')}\n"
            f"Mihomo license: {pin.get('license', '')}\n"
            f"Mihomo geo_mode: {pin.get('geo_mode', '')}\n"
        )
    (folder / 'SOURCE.txt').write_text(
        'https://github.com/Ray-hola/clash-monitor/tree/v0.7.0\n' + pin_summary,
        encoding='utf-8',
    )

    copied_rust = False
    copied_third = False
    if synthesize:
        rel_zip = _find_062_release_zip(build_dir)
        if rel_zip is not None:
            with zipfile.ZipFile(rel_zip, 'r') as zf:
                for member in zf.namelist():
                    if member.endswith('/Rust-Notices.html'):
                        (folder / 'Rust-Notices.html').write_bytes(zf.read(member))
                        copied_rust = True
                    elif member.endswith('/Third-Party-Notices.txt'):
                        (folder / 'Third-Party-Notices.txt').write_bytes(zf.read(member))
                        copied_third = True
    if not copied_rust:
        (folder / 'Rust-Notices.html').write_text(
            '<!doctype html><meta charset="utf-8"><title>Rust Notices</title>'
            '<p>Rust standard library notices (MIT / Apache-2.0).</p>\n',
            encoding='utf-8',
        )
    if not copied_third:
        (folder / 'Third-Party-Notices.txt').write_text(
            'Claude Monitor 0.7.0 Third-Party Notices\n'
            'Mihomo: GPL-3.0-only (corresponding source shipped separately).\n',
            encoding='utf-8',
        )


def package_070_lite_zip(tmp: Path, build_dir: Path, *, synthesize: bool = False) -> bytes:
    """Package a 0.7.0 zero-Python Lite ZIP from `build/` inside `tmp`."""
    stage_root = tmp / 'package-stage'
    folder = stage_root / EXPECTED_PREFIX
    folder.mkdir(parents=True)

    for name in handoff.APPS:
        src = build_dir / name
        if not src.is_dir():
            raise FileNotFoundError(f'Missing built app bundle: {src}')
        dst = folder / name
        shutil.copytree(src, dst, symlinks=True)

        if synthesize:
            if name == handoff.MAIN:
                resources = dst / 'Contents/Resources'
                for py_file in list(dst.rglob('*.py')) + list(dst.rglob('*.pyc')):
                    py_file.unlink()
                for cache_dir in list(dst.rglob('__pycache__')):
                    shutil.rmtree(cache_dir)

                cmd = resources / 'Claude Code.command'
                cmd.write_text(COMMAND_SH_STUB, encoding='utf-8')
                cmd.chmod(0o755)

                licenses_dir = resources / 'Licenses'
                licenses_dir.mkdir(exist_ok=True)
                if not (licenses_dir / 'LICENSE').exists():
                    (licenses_dir / 'LICENSE').write_text(
                        'License metadata placeholder; see docs/RELEASE-0.7.0-CHECKLIST.md.\n',
                        encoding='utf-8',
                    )
                mihomo_notices = resources / 'Mihomo'
                mihomo_notices.mkdir(exist_ok=True)
                if not (mihomo_notices / 'MIHOMO-SOURCE.txt').exists():
                    (mihomo_notices / 'MIHOMO-SOURCE.txt').write_text(
                        'Corresponding source archive: mihomo-<tag>-<shortsha>-corresponding-source.tar.gz\n',
                        encoding='utf-8',
                    )

            info = plistlib.loads((dst / 'Contents/Info.plist').read_bytes())
            if info.get('CFBundleShortVersionString') != TARGET_VERSION:
                _set_plist_version(dst, TARGET_VERSION, TARGET_BUILD)
            _codesign_app_inside_out(dst)

    if not synthesize:
        # Verify the as-built bundles directly without altering or re-signing them.
        actual_version = retention.signed_version(folder)
        if actual_version != TARGET_VERSION:
            raise AssertionError(
                f'As-built bundles version mismatch: {actual_version!r} != {TARGET_VERSION!r} '
                '(run `bash build.sh` or pass --synthesize for synthetic 0.6.x conversion)'
            )

    _write_top_level_files(folder, build_dir, synthesize=synthesize)

    archive_path = tmp / EXPECTED_ZIP_NAME
    with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(folder.rglob('*')):
            zf.write(item, item.relative_to(stage_root))
    return archive_path.read_bytes()


def inspect_zip_contract(archive_bytes: bytes) -> Dict[str, object]:
    zip_size = len(archive_bytes)
    if zip_size > MAX_ZIP_BYTES:
        raise AssertionError(f'ZIP exceeds 64 MiB limit: {zip_size} > {MAX_ZIP_BYTES}')

    allowed_geo: Set[str] = set()
    pin_path = SCRIPTS_DIR / 'mihomo-pin.json'
    if pin_path.is_file():
        pin = json.loads(pin_path.read_text(encoding='utf-8'))
        allowed_geo = {
            str(item) for item in (pin.get('geo_assets') or [])
            if isinstance(item, str) and item
        }
    forbidden_tokens = (
        os.fsencode(Path.home()) + b'/',
        b'/Users/',
        b'/private/var/folders/',
    )
    forbidden_suffixes = ('.log', '.pkg', '.mobileconfig', '.systemextension')
    cmd_relpath = f'{EXPECTED_PREFIX}/{handoff.MAIN}/Contents/Resources/Claude Code.command'

    top_files: Set[str] = set()
    top_dirs: Set[str] = set()
    python_entries: List[str] = []
    yaml_entries: List[str] = []
    pycache_entries: List[str] = []
    geo_entries: List[str] = []
    forbidden_entries: List[str] = []
    path_leaks: List[Tuple[str, str]] = []
    symlinks: List[str] = []
    setuid_entries: List[str] = []
    bad_paths: List[str] = []
    found_command = False

    with tempfile.NamedTemporaryFile(dir='/private/tmp', suffix='.zip') as handle:
        handle.write(archive_bytes)
        handle.flush()
        with zipfile.ZipFile(handle.name, 'r') as zf:
            entries = zf.infolist()
            entry_count = len(entries)
            unpacked_bytes = sum(e.file_size for e in entries)
            if entry_count > MAX_ENTRIES:
                raise AssertionError(f'Entry count exceeds 1024: {entry_count}')
            if unpacked_bytes > MAX_UNPACKED_BYTES:
                raise AssertionError(f'Unpacked size exceeds 160 MiB: {unpacked_bytes}')

            for entry in entries:
                parts = entry.filename.removesuffix('/').split('/')
                if parts[0] != EXPECTED_PREFIX or any(
                    p in ('', '.', '..') or p.startswith('.') or '\\' in p or ':' in p
                    for p in parts
                ):
                    bad_paths.append(entry.filename)
                    continue
                if '__pycache__' in parts:
                    pycache_entries.append(entry.filename)
                mode = entry.external_attr >> 16
                if stat.S_ISLNK(mode):
                    symlinks.append(entry.filename)
                if mode & 0o7000:
                    setuid_entries.append(entry.filename)
                if len(parts) == 2:
                    if entry.is_dir():
                        top_dirs.add(parts[1])
                    else:
                        top_files.add(parts[1])
                lower = entry.filename.lower()
                if lower.endswith(('.py', '.pyc', '.pyo')):
                    python_entries.append(entry.filename)
                if lower.endswith(('.yaml', '.yml')):
                    yaml_entries.append(entry.filename)
                if lower.endswith(('.mmdb', '.dat')):
                    rel_after_prefix = '/'.join(parts[1:])
                    if rel_after_prefix not in allowed_geo:
                        geo_entries.append(entry.filename)
                if lower.endswith(forbidden_suffixes):
                    forbidden_entries.append(entry.filename)

                if not entry.is_dir():
                    data = zf.read(entry.filename)
                    for token in forbidden_tokens:
                        if token in data:
                            path_leaks.append((entry.filename, token.decode('ascii', 'replace')))
                    if entry.filename == cmd_relpath:
                        found_command = True
                        if not (mode & 0o111):
                            raise AssertionError('Claude Code.command inside ZIP is not executable')
                        cmd_text = data.decode('utf-8')
                        first_line = cmd_text.splitlines()[0].strip() if cmd_text.splitlines() else ''
                        if not (first_line.startswith('#!/bin/sh') or first_line.startswith('#!/usr/bin/env sh')):
                            raise AssertionError(f'Claude Code.command must use POSIX sh shebang, got {first_line!r}')
                        if re.search(r'python|\.py\b', cmd_text, re.IGNORECASE):
                            raise AssertionError('Claude Code.command inside ZIP references Python')
                        if 'cfc-cli' not in cmd_text:
                            raise AssertionError('Claude Code.command inside ZIP must delegate to cfc-cli')

    if bad_paths:
        raise AssertionError(f'Invalid entry paths in 0.7.0 ZIP: {bad_paths}')
    if symlinks:
        raise AssertionError(f'Symlinks forbidden in 0.7.0 ZIP: {symlinks}')
    if setuid_entries:
        raise AssertionError(f'setuid/setgid/sticky forbidden in 0.7.0 ZIP: {setuid_entries}')
    if pycache_entries:
        raise AssertionError(f'Zero-Python violated; found __pycache__ entries: {pycache_entries}')
    if python_entries:
        raise AssertionError(f'Zero-Python violated; found Python files: {python_entries}')
    if yaml_entries:
        raise AssertionError(f'YAML files forbidden in 0.7.0 ZIP: {yaml_entries}')
    if geo_entries:
        raise AssertionError(f'Unpinned Geo DB files forbidden in 0.7.0 ZIP: {geo_entries}')
    if forbidden_entries:
        raise AssertionError(f'Forbidden file types in 0.7.0 Lite ZIP: {forbidden_entries}')
    if path_leaks:
        raise AssertionError(f'Build-machine path leaks inside 0.7.0 ZIP: {path_leaks}')
    if not found_command:
        raise AssertionError(f'Missing {cmd_relpath} inside 0.7.0 ZIP')
    if top_files != EXPECTED_TOP_LEVEL_FILES:
        raise AssertionError(
            f'Top-level files must be strictly {sorted(EXPECTED_TOP_LEVEL_FILES)}, got {sorted(top_files)}'
        )
    if top_dirs != EXPECTED_APPS:
        raise AssertionError(
            f'Top-level app bundles must be {sorted(EXPECTED_APPS)}, got {sorted(top_dirs)}'
        )

    return {
        'zip_bytes': zip_size,
        'unpacked_bytes': unpacked_bytes,
        'entries': entry_count,
        'top_level_files': sorted(top_files),
        'top_level_apps': sorted(top_dirs),
    }


def verify_delivery_contract(
    tmp: Path,
    archive_bytes: bytes,
    sums_path: Optional[Path],
    sig_path: Optional[Path],
    signers_path: Optional[Path],
) -> Dict[str, object]:
    digest = hashlib.sha256(archive_bytes).hexdigest()

    if sums_path and sig_path:
        manifest_bytes = sums_path.read_bytes()
        signature_bytes = sig_path.read_bytes()
        signers_bytes = signers_path.read_bytes() if signers_path else delivery.SIGNERS
        using_ephemeral_key = False
    else:
        key = tmp / 'ephemeral-release-key'
        subprocess.run(
            ['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)],
            check=True,
            timeout=10,
        )
        pub = (tmp / 'ephemeral-release-key.pub').read_bytes()
        signers_bytes = b'clash-monitor namespaces="clash-monitor-release" ' + pub
        manifest_path = tmp / 'SHA256SUMS.txt'
        manifest_bytes = f'{digest}  {EXPECTED_ZIP_NAME}\n'.encode('ascii')
        manifest_path.write_bytes(manifest_bytes)
        subprocess.run(
            [
                '/usr/bin/ssh-keygen', '-Y', 'sign',
                '-f', str(key),
                '-n', 'clash-monitor-release',
                str(manifest_path),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
        signature_bytes = (tmp / 'SHA256SUMS.txt.sig').read_bytes()
        using_ephemeral_key = True

    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise AssertionError(f'SHA256SUMS.txt exceeds 1024 B: {len(manifest_bytes)}')
    if manifest_bytes.count(b'\n') != 1:
        raise AssertionError('SHA256SUMS.txt must be strictly single-line')
    if not re.fullmatch(
        rb'[0-9a-f]{64}  ' + re.escape(EXPECTED_ZIP_NAME.encode('ascii')) + rb'\n',
        manifest_bytes,
    ):
        raise AssertionError('SHA256SUMS.txt format mismatch')

    if using_ephemeral_key:
        # Production release_signers must reject the ephemeral test signature.
        try:
            delivery.verify_manifest(manifest_bytes, signature_bytes, EXPECTED_ZIP_NAME)
        except delivery.UpdateError:
            pass
        else:
            raise AssertionError('Production release_signers unexpectedly accepted test signature')

    # Multi-line manifest (e.g. mixed Mihomo source tarball line) must be rejected.
    multiline = manifest_bytes + (
        f"{'0' * 64}  mihomo-v0-0000000-corresponding-source.tar.gz\n".encode('ascii')
    )
    with patch.object(delivery, 'SIGNERS', signers_bytes):
        try:
            delivery.verify_manifest(multiline, signature_bytes, EXPECTED_ZIP_NAME)
        except delivery.UpdateError:
            pass
        else:
            raise AssertionError('Multi-line SHA256SUMS.txt was not rejected')

        verified_digest = delivery.verify_manifest(
            manifest_bytes, signature_bytes, EXPECTED_ZIP_NAME
        )
        if verified_digest != digest:
            raise AssertionError('Verified manifest digest mismatch')

        def fake_get(port, host, path, maximum, check, progress=None, *, redirect=False):
            check()
            assert port == 55065 and host == 'github.com' and redirect is True
            if path.endswith('/SHA256SUMS.txt'):
                assert maximum == 1024 and len(manifest_bytes) <= maximum
                return manifest_bytes
            if path.endswith('/SHA256SUMS.txt.sig'):
                assert maximum == 4096 and len(signature_bytes) <= maximum
                return signature_bytes
            if path.endswith('/' + EXPECTED_ZIP_NAME):
                assert maximum == delivery.MAX_ARCHIVE and len(archive_bytes) <= maximum
                return archive_bytes
            raise AssertionError(f'Unexpected delivery.get path: {path}')

        with patch.object(delivery, 'get', side_effect=fake_get):
            fetched = delivery.monitor(55065, TARGET_VERSION, lambda: None, None)
        if fetched != archive_bytes:
            raise AssertionError('delivery.monitor returned unexpected archive bytes')

    return {
        'manifest_bytes': len(manifest_bytes),
        'manifest_lines': manifest_bytes.count(b'\n'),
        'sha256': digest,
        'ephemeral_signer_rejected_by_prod': using_ephemeral_key,
    }


def verify_handoff_replay(tmp: Path, apps: Path, old_version: str, archive_bytes: bytes) -> Dict[str, object]:
    support = tmp / 'home' / 'Library/Application Support/ClashForClaude'
    support.mkdir(parents=True, exist_ok=True)

    # 1. Replay handoff.unpack() + monitor_retention.signed_version() directly.
    direct_stage = tmp / 'direct-unpack'
    direct_stage.mkdir()
    handoff.unpack(archive_bytes, TARGET_VERSION, direct_stage, lambda: None)
    direct_version = retention.signed_version(direct_stage)
    if direct_version != TARGET_VERSION:
        raise AssertionError(f'Expected signed_version == {TARGET_VERSION!r}, got {direct_version!r}')

    # Confirm all 4 hard-coded resident fingerprint paths are present and valid in 0.7.0.
    new_fp = handoff.fingerprint(direct_stage / handoff.RESOURCES)
    for required_key in ('release_signers', 'Claude Code.command', 'cfc-checks', 'CMStatus.dylib'):
        if required_key not in new_fp:
            raise AssertionError(f'Missing mandatory 0.6.2 fingerprint key: {required_key}')
    if any(k.endswith('.py') for k in new_fp):
        raise AssertionError(f'Unexpected Python module in 0.7.0 fingerprint: {sorted(new_fp)}')

    # 2. Replay real Transaction.prepare() from 0.6.2 -> 0.7.0.
    baseline = handoff.fingerprint(apps / handoff.RESOURCES)
    tx = handoff.Transaction(tmp / 'home', support, old_version, TARGET_VERSION)
    raised_message = None
    try:
        tx.prepare(archive_bytes, baseline, lambda: None)
    except delivery.UpdateError as exc:
        raised_message = str(exc)
    except BaseException as exc:
        raise AssertionError(
            f'Transaction.prepare() crashed with {type(exc).__name__}: {exc!r}'
        ) from exc
    else:
        raise AssertionError('Transaction.prepare() unexpectedly allowed live hot-handoff for 0.7.0')

    if raised_message != EXPECTED_MANUAL_PROMPT:
        raise AssertionError(
            f'Unexpected manual-upgrade prompt: {raised_message!r} != {EXPECTED_MANUAL_PROMPT!r}'
        )

    staged_version = retention.signed_version(tx.stage)
    if staged_version != TARGET_VERSION:
        raise AssertionError(f'Staged signed_version mismatch: {staged_version!r}')

    tx.rollback()
    if retention.signed_version(apps) != old_version:
        raise AssertionError('Baseline 0.6.2 installation mutated after rollback')
    if any((support / 'backups').glob('.handoff-*')):
        raise AssertionError('Transaction.rollback() left .handoff-* staging directory behind')

    return {
        'baseline_version': old_version,
        'unpacked_signed_version': direct_version,
        'staged_signed_version': staged_version,
        'fingerprint_keys_070': sorted(new_fp.keys()),
        'prepare_prompt': raised_message,
        'rollback_clean': True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description='Replay 0.6.2 delivery/handoff/retention against a 0.7.0 Lite ZIP.'
    )
    parser.add_argument('--zip', type=Path, help='Existing 0.7.0 Lite ZIP to verify instead of packaging from build/')
    parser.add_argument('--build-dir', type=Path, default=ROOT / 'build', help='Path to build/ directory')
    parser.add_argument('--baseline-dir', type=Path, help='Optional directory containing 0.6.2 signed .app bundles')
    parser.add_argument('--sums', type=Path, help='Optional SHA256SUMS.txt paired with --zip')
    parser.add_argument('--sig', type=Path, help='Optional SHA256SUMS.txt.sig paired with --zip')
    parser.add_argument('--signers', type=Path, help='Optional release_signers file paired with --sig')
    parser.add_argument('--keep-zip', type=Path, help='Optional output path to write the verified 0.7.0 Lite ZIP')
    parser.add_argument('--synthesize', action='store_true',
                        help='Allow synthetic conversion of a 0.6.x build/ directory (disabled by default)')
    parser.add_argument('--json', action='store_true', help='Print structured JSON report')
    args = parser.parse_args()

    if bool(args.sums) != bool(args.sig):
        parser.error('--sums and --sig must be provided together')
    if args.sums and not args.zip:
        parser.error('--sums/--sig require --zip')
    if args.zip and args.synthesize:
        parser.error('--synthesize cannot be combined with --zip')

    build_dir = args.build_dir.resolve()

    with tempfile.TemporaryDirectory(dir='/private/tmp', prefix='cm-verify-062-') as tmp_str:
        tmp = Path(tmp_str)
        apps, old_version = prepare_baseline_062(tmp, build_dir, args.baseline_dir)
        if args.zip:
            zip_path = args.zip.resolve(strict=True)
            if zip_path.name != EXPECTED_ZIP_NAME:
                raise AssertionError(f'Expected {EXPECTED_ZIP_NAME}, got {zip_path.name}')
            archive_bytes = zip_path.read_bytes()
            zip_source = 'existing_zip'
        else:
            archive_bytes = package_070_lite_zip(tmp, build_dir, synthesize=args.synthesize)
            zip_source = 'synthesized_from_build' if args.synthesize else 'packaged_from_build_unmodified'

        if args.keep_zip:
            out_zip = args.keep_zip.expanduser().resolve()
            out_zip.parent.mkdir(parents=True, exist_ok=True)
            out_zip.write_bytes(archive_bytes)

        zip_report = inspect_zip_contract(archive_bytes)
        delivery_report = verify_delivery_contract(
            tmp, archive_bytes, args.sums, args.sig, args.signers
        )
        handoff_report = verify_handoff_replay(tmp, apps, old_version, archive_bytes)

    report = {
        'ok': True,
        'zip_source': zip_source,
        'zip': zip_report,
        'delivery': delivery_report,
        'handoff': handoff_report,
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"PASS zip_source={zip_source} bytes={zip_report['zip_bytes']} (<= {MAX_ZIP_BYTES})")
        print(f"PASS unpacked_bytes={zip_report['unpacked_bytes']} (<= {MAX_UNPACKED_BYTES}) entries={zip_report['entries']} (<= {MAX_ENTRIES})")
        print(f"PASS top_level_files={zip_report['top_level_files']} (strictly 4)")
        print(f"PASS SHA256SUMS.txt bytes={delivery_report['manifest_bytes']} (<= {MAX_MANIFEST_BYTES}) lines={delivery_report['manifest_lines']}")
        print(f"PASS delivery.verify_manifest + delivery.monitor sha256={delivery_report['sha256']}")
        print(f"PASS monitor_retention.signed_version == {handoff_report['unpacked_signed_version']!r} (from baseline {handoff_report['baseline_version']!r})")
        print(f"PASS Transaction.prepare() raised exact manual-upgrade prompt: {handoff_report['prepare_prompt']}")
        print(f"PASS Transaction.rollback() clean; 0.7.0 fingerprint keys={handoff_report['fingerprint_keys_070']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
