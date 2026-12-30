"""Build a macOS arm64 ZIP. Only --sign uses the local dedicated release key."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from monitor_retention import APPS, signed_version

ROOT = Path(__file__).resolve().parents[1]
CARGO_BIN = Path(os.environ.get('CARGO') or (Path.home() / '.cargo/bin/cargo'))
RUSTC_BIN = Path(os.environ.get('RUSTC') or (CARGO_BIN.parent / 'rustc'))
ARCH = 'aarch64-apple-darwin'

RUST_MANIFESTS = (
    'checks-rs/Cargo.toml',
    'gateway-rs/Cargo.toml',
    'helper-rs/Cargo.toml',
    'server-rs/Cargo.toml',
    'cm-proto/Cargo.toml',
)
NATIVE_MACOS_BINARIES = (
    'cfc-gateway',
    'cfc-checks',
    'cm-helper',
    'cfc-cli',
)
EXPECTED_DISPLAY_NAMES = {
    'Clash Monitor.app': 'Claude Monitor',
    'Clash Monitor Checks.app': 'Claude Monitor · 完整检测',
    'Claude Gateway.app': 'Claude · 受保护入口',
}
TOP_LEVEL_FILES = frozenset({
    'SOURCE.txt',
    'INSTALL.md',
    'Rust-Notices.html',
    'Third-Party-Notices.txt',
})
REQUIRED_CHECKS_WEB_FILES = (
    'index.html',
    'checks.js',
    'checks.css',
    'targets.json',
)
DEFAULT_MIHOMO_NOTICES = (
    'LICENSE',
    'MIHOMO-SOURCE.txt',
    'MIHOMO-THIRD-PARTY-NOTICES.txt',
)
MIHOMO_SOURCE_ARCHIVE_RE = re.compile(
    r'^mihomo-[A-Za-z0-9._+-]+-corresponding-source\.tar\.gz$'
)
MIHOMO_SOURCE_MANIFEST_NAME = 'SHA256SUMS-Mihomo-Source.txt'
MAX_MANIFEST_BYTES = 1024
LITE_MAX_ARCHIVE_BYTES = 64 << 20
LITE_MAX_UNPACKED_BYTES = 160 << 20
LITE_MAX_ENTRIES = 1024

MACHO_MAGICS = (
    b'\xfe\xed\xfa\xce',
    b'\xce\xfa\xed\xfe',
    b'\xfe\xed\xfa\xcf',
    b'\xcf\xfa\xed\xfe',
    b'\xca\xfe\xba\xbe',
    b'\xbe\xba\xfe\xca',
)
FORBIDDEN_SUFFIXES = frozenset({
    '.py',
    '.pyc',
    '.pyo',
    '.log',
    '.pkg',
    '.mobileconfig',
    '.systemextension',
    '.yaml',
    '.yml',
    '.mmdb',
    '.dat',
})
GPLV3_COMPATIBLE_LICENSE_TOKENS = frozenset({
    'MIT',
    'Apache-2.0',
    'Unicode-3.0',
    'Unicode-DFS-2016',
    'BSL-1.0',
    'Unlicense',
    '0BSD',
    'ISC',
    'BSD-2-Clause',
    'BSD-3-Clause',
    'Zlib',
    'CC0-1.0',
    'LLVM-exception',
    'CDLA-Permissive-2.0',
})
SANTA_NOTICES = {
    'SantaLicense.txt': '8c6db340475136df3c1201d458fa5755698eace76e510471ecc9d857d6083dac',
    'ThirdPartyLicenses.txt': '2c15cad129a96ac6aa400cbc4a542c99f045ee07f9ff22d29ebc89d4e3fbc572',
}


def output(*args, cwd=ROOT, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def _resolve_sdk(source):
    # /usr/bin/python3's CLT shim injects its own SDKROOT (e.g. a beta SDK),
    # so clear SDKROOT before asking scripts/macos-sdk.sh for the pinned SDK.
    env = os.environ.copy()
    env.pop('SDKROOT', None)
    return output('/bin/bash', 'scripts/macos-sdk.sh', cwd=source, env=env)


def _forbidden_path_tokens():
    return (
        os.fsencode(Path.home()) + b'/',
        b'/Users/',
        b'/private/var/folders/',
    )


def _check_no_path_leaks(data, label):
    for token in _forbidden_path_tokens():
        if token in data:
            raise ValueError(f'Build machine path leak ({token.decode("ascii", "replace")}) in {label}')


def _validate_license_expression(crate_name, license_expr):
    if not license_expr or not isinstance(license_expr, str):
        raise ValueError('Missing license metadata for ' + crate_name)
    tokens = [
        tok for tok in re.split(r'[\s()/]+', license_expr)
        if tok and tok not in ('OR', 'AND', 'WITH')
    ]
    if not tokens:
        raise ValueError('Empty license expression for ' + crate_name)
    unknown = [tok for tok in tokens if tok not in GPLV3_COMPATIBLE_LICENSE_TOKENS]
    if unknown:
        raise ValueError(f'Unverified or GPLv3-incompatible license for {crate_name}: {license_expr}')


def _load_mihomo_pin(source, *, required=False):
    pin_path = source / 'scripts/mihomo-pin.json'
    if pin_path.is_symlink() or not pin_path.is_file():
        if required:
            raise ValueError('Missing scripts/mihomo-pin.json')
        return {}
    return json.loads(pin_path.read_text(encoding='utf-8'))


def _validate_finalized_mihomo_pin(pin):
    if not isinstance(pin, dict) or not pin:
        raise ValueError('Missing or empty scripts/mihomo-pin.json')
    status = pin.get('status')
    if not isinstance(status, str) or not status.strip() or status.strip().lower().startswith('pending'):
        raise ValueError(f'Mihomo pin is not finalized (status={status!r})')

    upstream = pin.get('upstream') or {}
    tag = upstream.get('tag')
    commit_sha = upstream.get('commit_sha')
    if not isinstance(tag, str) or not tag.strip() or any(ch.isspace() for ch in tag):
        raise ValueError(f'Invalid pinned upstream.tag: {tag!r}')
    if not isinstance(commit_sha, str) or not re.fullmatch(r'[0-9a-f]{40}', commit_sha):
        raise ValueError(f'Invalid pinned upstream.commit_sha: {commit_sha!r}')

    binary_pin = pin.get('binary') or {}
    unsigned_sha = binary_pin.get('unsigned_sha256')
    signed_sha = binary_pin.get('signed_sha256')
    if not isinstance(unsigned_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', unsigned_sha):
        raise ValueError(f'Invalid pinned binary.unsigned_sha256: {unsigned_sha!r}')
    if not isinstance(signed_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', signed_sha):
        raise ValueError(f'Invalid pinned binary.signed_sha256: {signed_sha!r}')

    gpl_pin = pin.get('gplv3_section_6') or {}
    tar_pin = gpl_pin.get('corresponding_source_tarball') or {}
    tar_name = tar_pin.get('filename')
    tar_sha = tar_pin.get('sha256')
    tar_size = tar_pin.get('size_bytes')
    if not isinstance(tar_name, str) or not MIHOMO_SOURCE_ARCHIVE_RE.fullmatch(tar_name):
        raise ValueError(f'Invalid pinned corresponding_source_tarball.filename: {tar_name!r}')
    if not isinstance(tar_sha, str) or not re.fullmatch(r'[0-9a-f]{64}', tar_sha):
        raise ValueError(f'Invalid pinned corresponding_source_tarball.sha256: {tar_sha!r}')
    if not isinstance(tar_size, int) or isinstance(tar_size, bool) or tar_size <= 0:
        raise ValueError(f'Invalid pinned corresponding_source_tarball.size_bytes: {tar_size!r}')

    notice_files = tuple(gpl_pin.get('bundle_notice_files') or DEFAULT_MIHOMO_NOTICES)
    if not set(DEFAULT_MIHOMO_NOTICES).issubset(notice_files):
        raise ValueError(f'bundle_notice_files must include {DEFAULT_MIHOMO_NOTICES}, got {notice_files}')
    return pin


def _allowed_geo_relpaths(pin):
    assets = (pin or {}).get('geo_assets') or []
    return {str(item) for item in assets if isinstance(item, str) and item}


def _is_macho(path):
    with path.open('rb') as handle:
        head = handle.read(4)
    if head not in MACHO_MAGICS:
        return False
    desc = output('/usr/bin/file', '-b', str(path))
    return 'Mach-O' in desc


def _check_macho_arm64(path, *, expected_kind='executable', check_pure_go=False):
    if output('/usr/bin/lipo', '-archs', str(path)) != 'arm64':
        raise ValueError('Wrong architecture for ' + path.name)
    desc = output('/usr/bin/file', '-b', str(path))
    if expected_kind == 'dylib':
        if 'Mach-O 64-bit dynamically linked shared library arm64' not in desc:
            raise ValueError(f'Expected arm64 Mach-O dylib for {path.name}, got {desc!r}')
    else:
        if 'Mach-O 64-bit executable arm64' not in desc:
            raise ValueError(f'Expected arm64 Mach-O executable for {path.name}, got {desc!r}')
    if check_pure_go:
        otool_out = output('/usr/bin/otool', '-L', str(path))
        for line in otool_out.splitlines()[1:]:
            dep = line.strip().split(' (', 1)[0]
            if dep and not dep.startswith(('/usr/lib/', '/System/Library/')):
                raise ValueError(f'Non-system dynamic dependency in pure-Go {path.name}: {dep}')


def _is_first_party_package(pkg, source_root):
    manifest_path = pkg.get('manifest_path')
    if not manifest_path:
        return False
    try:
        Path(manifest_path).resolve().relative_to(source_root)
        return True
    except ValueError:
        return False


def _resolve_transitive_dep_ids(metadata):
    resolve = metadata.get('resolve') or {}
    nodes = {node['id']: node for node in resolve.get('nodes') or []}
    seeds = list(metadata.get('workspace_members') or [])
    root_id = resolve.get('root')
    if root_id and root_id not in seeds:
        seeds.append(root_id)
    visited = set()
    queue = list(seeds)
    while queue:
        pkg_id = queue.pop()
        if pkg_id in visited:
            continue
        visited.add(pkg_id)
        node = nodes.get(pkg_id)
        if not node:
            continue
        deps = node.get('deps')
        if deps is not None:
            for dep in deps:
                dep_kinds = dep.get('dep_kinds') or []
                if not dep_kinds or any(k.get('kind') in (None, 'build') for k in dep_kinds):
                    queue.append(dep['pkg'])
        else:
            for dep_id in node.get('dependencies') or []:
                queue.append(dep_id)
    return visited


def notices(source, folder, mihomo=None, sdk=None):
    source_root = Path(source).resolve(strict=True)
    cargo_env = dict(os.environ)
    if sdk:
        cargo_env['SDKROOT'] = sdk
    needed = set()
    packages = {}
    for manifest in RUST_MANIFESTS:
        common = ['--offline', '--locked', '--manifest-path', manifest]
        metadata = json.loads(output(CARGO_BIN, 'metadata', '--format-version', '1',
                                     '--filter-platform', ARCH, *common, cwd=source_root, env=cargo_env))
        pkg_by_id = {pkg['id']: pkg for pkg in metadata['packages']}
        transitive_ids = _resolve_transitive_dep_ids(metadata)
        manifest_deps = set()
        for pkg_id in transitive_ids:
            item = pkg_by_id.get(pkg_id)
            if item is None:
                raise ValueError('Missing dependency metadata for package id: ' + pkg_id)
            if _is_first_party_package(item, source_root):
                continue
            key = item['name'] + ' v' + item['version']
            manifest_deps.add(key)
            needed.add(key)
            existing = packages.get(key)
            if existing is None:
                packages[key] = item
            elif existing.get('license') != item.get('license'):
                raise ValueError('Conflicting dependency license for ' + key)
        if manifest == 'helper-rs/Cargo.toml':
            yaml_crates = sorted(
                dep for dep in manifest_deps
                if any(tok in dep.lower() for tok in ('yaml', 'saphyr'))
            )
            if yaml_crates:
                raise ValueError(f'Zero-YAML Root TCB violation in helper-rs: {yaml_crates}')

    sections = []
    for name in sorted(needed):
        item = packages.get(name)
        if item is None:
            raise ValueError('Missing dependency metadata: ' + name)
        license_expr = item.get('license')
        _validate_license_expression(name, license_expr)
        path = Path(item['manifest_path']).parent
        texts = [
            file.read_text(encoding='utf-8')
            for file in sorted(path.iterdir())
            if file.is_file() and not file.is_symlink()
            and file.name.startswith(('LICENSE', 'COPYING', 'NOTICE', 'COPYRIGHT', 'UNLICENSE'))
        ]
        if not texts:
            raise ValueError('Missing notice for ' + name)
        sections.append('\n'.join([name, license_expr, *texts]))

    if mihomo:
        mihomo_block = [
            'mihomo',
            'GPL-3.0-only',
            'Bundled binary: Clash Monitor.app/Contents/Helpers/mihomo',
            'Bundled notices: Clash Monitor.app/Contents/Resources/Mihomo/',
            f'Corresponding source archive: {mihomo["source_tarball"].name} (sha256: {mihomo["source_sha256"]})',
        ]
        for notice_name in mihomo['notice_files']:
            mihomo_block.append(f'--- Mihomo {notice_name} ---')
            mihomo_block.append(mihomo['notices'][notice_name])
        sections.append('\n'.join(mihomo_block))

    combined = '\n\n'.join(sections) + '\n'
    _check_no_path_leaks(combined.encode('utf-8'), 'Third-Party-Notices.txt')
    (folder / 'Third-Party-Notices.txt').write_text(combined, encoding='utf-8')

    sysroot = Path(output(RUSTC_BIN, '--print', 'sysroot', cwd=source_root, env=cargo_env))
    shutil.copyfile(sysroot / 'share/doc/rust/COPYRIGHT-library.html', folder / 'Rust-Notices.html')


def _validate_tar_link_target(member, member_parts):
    link = member.linkname
    if not link or link.startswith('/') or '\\' in link or '\x00' in link:
        raise ValueError(f'Unsafe link target in Mihomo source archive: {member.name} -> {link!r}')
    if member.issym():
        parent_parts = member_parts[:-1]
        joined = posixpath.normpath(posixpath.join(*parent_parts, link)) if parent_parts else posixpath.normpath(link)
    else:
        joined = posixpath.normpath(link)
    if joined in ('..', '.') or joined.startswith('../') or joined.startswith('/'):
        raise ValueError(f'Escaping link target in Mihomo source archive: {member.name} -> {link!r}')


def _verify_build_info_json(raw_bytes, pin):
    info = json.loads(raw_bytes.decode('utf-8'))
    if not isinstance(info, dict):
        raise ValueError('BUILD-INFO.json must be a JSON object')
    upstream = pin['upstream']
    binary_pin = pin['binary']
    build_pin = pin.get('build') or {}

    info_upstream = info.get('upstream') if isinstance(info.get('upstream'), dict) else {}
    info_binary = info.get('binary') if isinstance(info.get('binary'), dict) else {}
    info_build = info.get('build') if isinstance(info.get('build'), dict) else {}

    tag = info_upstream.get('tag') or info.get('tag')
    commit_sha = info_upstream.get('commit_sha') or info.get('commit_sha')
    unsigned_sha = info_binary.get('unsigned_sha256') or info.get('unsigned_sha256')
    if tag != upstream['tag']:
        raise ValueError(f'BUILD-INFO.json tag mismatch: {tag!r} != {upstream["tag"]!r}')
    if commit_sha != upstream['commit_sha']:
        raise ValueError(f'BUILD-INFO.json commit_sha mismatch: {commit_sha!r} != {upstream["commit_sha"]!r}')
    if unsigned_sha != binary_pin['unsigned_sha256']:
        raise ValueError(
            f'BUILD-INFO.json unsigned_sha256 mismatch: {unsigned_sha!r} != {binary_pin["unsigned_sha256"]!r}'
        )

    pinned_go = build_pin.get('go_version')
    if pinned_go:
        info_go = info_build.get('go_version') or info.get('go_version')
        if info_go != pinned_go:
            raise ValueError(f'BUILD-INFO.json go_version mismatch: {info_go!r} != {pinned_go!r}')

    forbidden_tags = set(build_pin.get('forbidden_tags') or ['with_gvisor'])
    tags_raw = info_build.get('build_tags') if 'build_tags' in info_build else info.get('build_tags', info.get('tags', []))
    if isinstance(tags_raw, str):
        tags = {t for t in re.split(r'[\s,]+', tags_raw) if t}
    elif isinstance(tags_raw, list):
        tags = {str(t) for t in tags_raw}
    else:
        tags = set()
    bad_tags = sorted(tags & forbidden_tags)
    if bad_tags:
        raise ValueError(f'Forbidden build tags in BUILD-INFO.json: {bad_tags}')


def _verify_build_mihomo_sh(raw_bytes, pin):
    text = raw_bytes.decode('utf-8')
    if not text.strip():
        raise ValueError('Empty build-mihomo.sh in Mihomo source archive')
    for required_tok in ('CGO_ENABLED=0', '-mod=vendor', '-trimpath'):
        if required_tok not in text:
            raise ValueError(f'build-mihomo.sh missing required deterministic flag {required_tok!r}')
    forbidden_tags = (pin.get('build') or {}).get('forbidden_tags') or ['with_gvisor']
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        for bad in forbidden_tags:
            if re.search(r'\b' + re.escape(bad) + r'\b', stripped):
                raise ValueError(f'Forbidden tag {bad!r} found in build-mihomo.sh')


def _verify_corresponding_source_tarball(tarball, pin):
    required_files = {
        'build-mihomo.sh',
        'BUILD-INFO.json',
        'LICENSE',
        'MIHOMO-THIRD-PARTY-NOTICES.txt',
    }
    found_contents = {}
    has_vendor_file = False
    has_go_mod = False
    has_non_vendor_go = False
    member_count = 0

    with tarfile.open(tarball, 'r:gz') as archive:
        for member in archive.getmembers():
            member_count += 1
            raw_name = member.name
            if raw_name.startswith('/') or '\\' in raw_name or '\x00' in raw_name:
                raise ValueError(f'Unsafe path in Mihomo source archive: {raw_name}')
            parts = [p for p in raw_name.split('/') if p and p != '.']
            if any(p == '..' for p in parts):
                raise ValueError(f'Path traversal in Mihomo source archive: {raw_name}')
            if member.mode & 0o7000:
                raise ValueError(f'Special mode bits in Mihomo source archive: {raw_name}')
            if member.isdev() or member.isfifo():
                raise ValueError(f'Device or FIFO node in Mihomo source archive: {raw_name}')
            if not parts:
                continue
            if member.issym() or member.islnk():
                _validate_tar_link_target(member, parts)
                continue
            rel_candidates = [parts]
            if len(parts) > 1:
                rel_candidates.append(parts[1:])
            for cand in rel_candidates:
                if len(cand) == 1 and member.isfile() and cand[0] in required_files and cand[0] not in found_contents:
                    extracted = archive.extractfile(member)
                    if extracted is None:
                        raise ValueError(f'Unable to extract {cand[0]} from Mihomo source archive')
                    data = extracted.read()
                    if not data:
                        raise ValueError(f'Empty {cand[0]} in Mihomo source archive')
                    _check_no_path_leaks(data, f'{tarball.name}:{cand[0]}')
                    found_contents[cand[0]] = data
                if member.isfile() and cand[0] == 'vendor' and len(cand) >= 2:
                    has_vendor_file = True
                if member.isfile() and cand == ['go.mod']:
                    has_go_mod = True
                if member.isfile() and cand[0] != 'vendor' and cand[-1].endswith('.go'):
                    has_non_vendor_go = True

    if member_count == 0:
        raise ValueError('Empty Mihomo corresponding source archive')
    missing = required_files - set(found_contents)
    if missing:
        raise ValueError(f'Mihomo corresponding source archive missing required files: {sorted(missing)}')
    if not has_vendor_file:
        raise ValueError('Mihomo corresponding source archive missing non-empty vendor/ directory')
    if not (has_go_mod and has_non_vendor_go):
        raise ValueError('Mihomo corresponding source archive missing go.mod and non-vendor .go sources')

    lic_bytes = found_contents['LICENSE']
    if b'GNU GENERAL PUBLIC LICENSE' not in lic_bytes or b'Version 3' not in lic_bytes:
        raise ValueError('Mihomo source archive LICENSE does not contain GPLv3 text')
    _verify_build_info_json(found_contents['BUILD-INFO.json'], pin)
    _verify_build_mihomo_sh(found_contents['build-mihomo.sh'], pin)


def prepare_mihomo_assets(source, assets_dir):
    root_license = source / 'LICENSE'
    if root_license.is_symlink() or not root_license.is_file() or root_license.stat().st_size == 0:
        raise ValueError('Gate 0 block: root LICENSE file is required before bundling GPLv3 Mihomo')
    _check_no_path_leaks(root_license.read_bytes(), 'LICENSE')

    assets = Path(assets_dir)
    if assets.is_symlink() or not assets.is_dir():
        raise ValueError(f'Invalid --with-mihomo directory: {assets}')
    assets = assets.resolve(strict=True)
    pin = _validate_finalized_mihomo_pin(_load_mihomo_pin(source, required=True))
    binary_pin = pin['binary']
    build_pin = pin.get('build') or {}
    gpl_pin = pin['gplv3_section_6']
    tar_pin = gpl_pin['corresponding_source_tarball']

    notice_files = tuple(gpl_pin.get('bundle_notice_files') or DEFAULT_MIHOMO_NOTICES)
    if not set(DEFAULT_MIHOMO_NOTICES).issubset(notice_files):
        raise ValueError(f'bundle_notice_files missing required entries: {notice_files}')

    mihomo_bin = assets / 'mihomo'
    if mihomo_bin.is_symlink() or not mihomo_bin.is_file():
        raise ValueError(f'Missing regular mihomo binary in {assets}')
    if mihomo_bin.lstat().st_mode & 0o7000:
        raise ValueError('mihomo binary has setuid/setgid/sticky bits')
    _check_macho_arm64(
        mihomo_bin,
        expected_kind='executable',
        check_pure_go=(build_pin.get('cgo_enabled') == 0),
    )
    bin_bytes = mihomo_bin.read_bytes()
    if not bin_bytes:
        raise ValueError('mihomo binary is empty')
    _check_no_path_leaks(bin_bytes, 'mihomo')
    input_sha256 = hashlib.sha256(bin_bytes).hexdigest()
    pinned_unsigned = binary_pin['unsigned_sha256']
    pinned_signed = binary_pin['signed_sha256']
    if input_sha256 not in (pinned_unsigned, pinned_signed):
        raise ValueError(f'mihomo binary digest mismatch against scripts/mihomo-pin.json: {input_sha256}')

    notice_texts = {}
    for name in notice_files:
        src = assets / name
        if src.is_symlink() or not src.is_file():
            raise ValueError(f'Missing Mihomo GPLv3 notice: {name}')
        if src.lstat().st_mode & 0o7000:
            raise ValueError(f'Mihomo notice has unsafe mode bits: {name}')
        raw = src.read_bytes()
        if not raw:
            raise ValueError(f'Empty Mihomo notice: {name}')
        if name == 'LICENSE' and (b'GNU GENERAL PUBLIC LICENSE' not in raw or b'Version 3' not in raw):
            raise ValueError('Mihomo LICENSE notice does not contain GPLv3 text')
        _check_no_path_leaks(raw, name)
        notice_texts[name] = raw.decode('utf-8')

    pinned_tar_name = tar_pin['filename']
    tarball = assets / pinned_tar_name
    if tarball.is_symlink() or not tarball.is_file():
        raise ValueError(f'Missing pinned Mihomo corresponding source archive: {pinned_tar_name}')

    if tarball.lstat().st_mode & 0o7000:
        raise ValueError(f'Mihomo source archive has unsafe mode bits: {tarball.name}')
    tar_size = tarball.stat().st_size
    if tar_size <= 0:
        raise ValueError(f'Empty Mihomo corresponding source archive: {tarball.name}')
    pinned_tar_size = tar_pin['size_bytes']
    if tar_size != pinned_tar_size:
        raise ValueError(f'Mihomo source archive size mismatch: {tar_size} != {pinned_tar_size}')

    h = hashlib.sha256()
    with tarball.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    tar_sha256 = h.hexdigest()
    pinned_tar_sha = tar_pin['sha256']
    if tar_sha256 != pinned_tar_sha:
        raise ValueError(f'Mihomo source archive SHA-256 mismatch: {tar_sha256} != {pinned_tar_sha}')

    _verify_corresponding_source_tarball(tarball, pin)

    return {
        'dir': assets,
        'binary': mihomo_bin,
        'notice_files': notice_files,
        'notices': notice_texts,
        'source_tarball': tarball,
        'source_sha256': tar_sha256,
        'source_size': tar_size,
        'pin': pin,
    }


def bundle_santa(folder, assets):
    import delivery
    app = folder / 'Clash Monitor.app'
    installers = app / 'Contents/Resources/Installers'
    installers.mkdir()
    for name, digest in {**SANTA_NOTICES, delivery.SANTA_FILE: delivery.SANTA_HASH}.items():
        src = assets / name
        if src.is_symlink() or not src.is_file() or hashlib.sha256(src.read_bytes()).hexdigest() != digest:
            raise ValueError('Unexpected or missing Santa resource: ' + name)
        shutil.copyfile(src, installers / name)
        (installers / name).chmod(0o644)
    delivery.verify_santa(installers / delivery.SANTA_FILE)
    subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', str(app)], check=True)
    subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], check=True)


def verify(folder, version, full=False, with_mihomo=False, pin=None):
    if signed_version(folder) != version:
        raise ValueError('Version mismatch')

    top_files = set()
    top_dirs = set()
    for entry in folder.iterdir():
        if entry.is_symlink():
            raise ValueError('Unexpected top-level symlink: ' + entry.name)
        if entry.is_dir():
            top_dirs.add(entry.name)
        elif entry.is_file():
            top_files.add(entry.name)
        else:
            raise ValueError('Unexpected top-level entry: ' + entry.name)
    if top_files != TOP_LEVEL_FILES:
        raise ValueError(f'Top-level files must be strictly {sorted(TOP_LEVEL_FILES)}, got {sorted(top_files)}')
    if top_dirs != set(APPS):
        raise ValueError(f'Top-level app bundles must be {sorted(APPS)}, got {sorted(top_dirs)}')

    icon = (folder / 'Clash Monitor.app/Contents/Resources/AppIcon.icns').read_bytes()
    if with_mihomo:
        pin = _validate_finalized_mihomo_pin(pin)
    binary_pin = (pin or {}).get('binary') or {}
    build_pin = (pin or {}).get('build') or {}
    gpl_pin = (pin or {}).get('gplv3_section_6') or {}
    mihomo_notice_files = tuple(gpl_pin.get('bundle_notice_files') or DEFAULT_MIHOMO_NOTICES)
    allowed_geo = _allowed_geo_relpaths(pin)
    bundle_versions = set()

    for app, (_, executable) in APPS.items():
        app_dir = folder / app
        contents = app_dir / 'Contents'
        info = plistlib.loads((contents / 'Info.plist').read_bytes())
        expected_display = EXPECTED_DISPLAY_NAMES.get(app)
        if expected_display and info.get('CFBundleDisplayName') != expected_display:
            raise ValueError(f'Unexpected CFBundleDisplayName in {app}: {info.get("CFBundleDisplayName")!r}')
        bundle_ver = str(info.get('CFBundleVersion', ''))
        if not re.fullmatch(r'[0-9]+', bundle_ver):
            raise ValueError(f'Invalid CFBundleVersion in {app}: {info.get("CFBundleVersion")!r}')
        bundle_versions.add(bundle_ver)
        if (contents / 'Resources/AppIcon.icns').read_bytes() != icon:
            raise ValueError('Unexpected local icon in ' + app)

        binaries = [contents / 'MacOS' / executable]
        if app == 'Clash Monitor.app':
            resources = contents / 'Resources'
            for filename in ('release_signers', 'Claude Code.command', 'AppIcon.icns'):
                res = resources / filename
                if res.is_symlink() or not res.is_file():
                    raise ValueError('Missing required resource: ' + filename)
            cmd = resources / 'Claude Code.command'
            if not os.access(cmd, os.X_OK):
                raise ValueError('Claude Code.command must be executable')
            cmd_text = cmd.read_text(encoding='utf-8')
            first_line = cmd_text.splitlines()[0].strip() if cmd_text.splitlines() else ''
            if not (first_line.startswith('#!/bin/sh') or first_line.startswith('#!/usr/bin/env sh')):
                raise ValueError('Claude Code.command must be a zero-Python POSIX sh script')
            if re.search(r'python|\.py\b', cmd_text, re.IGNORECASE):
                raise ValueError('Claude Code.command must not reference Python')
            if 'cfc-cli' not in cmd_text:
                raise ValueError('Claude Code.command must delegate to cfc-cli')

            checks_web = resources / 'ChecksWeb'
            if checks_web.is_symlink() or not checks_web.is_dir():
                raise ValueError('Missing ChecksWeb resources')
            for web_name in REQUIRED_CHECKS_WEB_FILES:
                web_file = checks_web / web_name
                if web_file.is_symlink() or not web_file.is_file():
                    raise ValueError('Missing ChecksWeb file: ' + web_name)

            for native_bin in NATIVE_MACOS_BINARIES:
                binaries.append(contents / 'MacOS' / native_bin)
            binaries.append(contents / 'Frameworks/CMStatus.dylib')

            mihomo_bin = contents / 'Helpers/mihomo'
            mihomo_notices_dir = resources / 'Mihomo'
            if with_mihomo:
                bundle_license = resources / 'Licenses/LICENSE'
                if bundle_license.is_symlink() or not bundle_license.is_file() or bundle_license.stat().st_size == 0:
                    raise ValueError('Missing or empty Contents/Resources/Licenses/LICENSE for --with-mihomo')
                if mihomo_bin.is_symlink() or not mihomo_bin.is_file():
                    raise ValueError('Missing bundled Contents/Helpers/mihomo')
                _check_macho_arm64(
                    mihomo_bin,
                    expected_kind='executable',
                    check_pure_go=(build_pin.get('cgo_enabled') == 0),
                )
                binaries.append(mihomo_bin)
                pinned_signed = binary_pin['signed_sha256']
                actual_sha = hashlib.sha256(mihomo_bin.read_bytes()).hexdigest()
                if actual_sha != pinned_signed:
                    raise ValueError(f'Bundled mihomo SHA-256 mismatch: {actual_sha} != {pinned_signed}')
                cm_helper = contents / 'MacOS/cm-helper'
                if cm_helper.is_symlink() or not cm_helper.is_file():
                    raise ValueError('Missing Contents/MacOS/cm-helper')
                if actual_sha.encode('ascii') not in cm_helper.read_bytes():
                    raise ValueError(f'Compiled cm-helper does not embed pinned mihomo SHA-256: {actual_sha}')
                if mihomo_notices_dir.is_symlink() or not mihomo_notices_dir.is_dir():
                    raise ValueError('Missing Contents/Resources/Mihomo notices directory')
                if not set(DEFAULT_MIHOMO_NOTICES).issubset(mihomo_notice_files):
                    raise ValueError('Incomplete Mihomo notice list')
                for notice_name in mihomo_notice_files:
                    notice_path = mihomo_notices_dir / notice_name
                    if notice_path.is_symlink() or not notice_path.is_file() or notice_path.stat().st_size == 0:
                        raise ValueError('Missing or empty Mihomo notice: ' + notice_name)
            else:
                if os.path.lexists(mihomo_bin):
                    raise ValueError('Unexpected Contents/Helpers/mihomo in build without --with-mihomo')
                if os.path.lexists(mihomo_notices_dir):
                    raise ValueError('Unexpected Contents/Resources/Mihomo in build without --with-mihomo')

        checked_binaries = set()
        for path in binaries:
            if path.is_symlink() or not path.is_file():
                raise ValueError('Missing required binary: ' + str(path.relative_to(folder)))
            expected_kind = 'dylib' if path.suffix == '.dylib' else 'executable'
            _check_macho_arm64(path, expected_kind=expected_kind)
            if not os.access(path, os.X_OK):
                raise ValueError('Missing executable mode for ' + path.name)
            subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(path)],
                           check=True, capture_output=True, timeout=20)
            checked_binaries.add(path)

        for item in app_dir.rglob('*'):
            if item.is_symlink() or not item.is_file() or item in checked_binaries:
                continue
            if _is_macho(item):
                expected_kind = 'dylib' if item.suffix == '.dylib' else 'executable'
                _check_macho_arm64(item, expected_kind=expected_kind)
                if not os.access(item, os.X_OK):
                    raise ValueError('Missing executable mode for Mach-O ' + str(item.relative_to(folder)))
                subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(item)],
                               check=True, capture_output=True, timeout=20)

        if any(app_dir.rglob('*.app')):
            raise ValueError('Unexpected nested app')

    if len(bundle_versions) != 1:
        raise ValueError(f'Mismatched CFBundleVersion across app bundles: {sorted(bundle_versions)}')

    allowed_pkg = None
    if full:
        import delivery
        allowed_pkg = folder / 'Clash Monitor.app/Contents/Resources/Installers' / delivery.SANTA_FILE
        delivery.verify_santa(allowed_pkg)
        for name, digest in SANTA_NOTICES.items():
            notice_file = allowed_pkg.parent / name
            if notice_file.is_symlink() or not notice_file.is_file():
                raise ValueError('Missing Santa notice: ' + name)
            if hashlib.sha256(notice_file.read_bytes()).hexdigest() != digest:
                raise ValueError('Unexpected Santa notice: ' + name)

    for path in folder.rglob('*'):
        rel = path.relative_to(folder).as_posix()
        if path.is_symlink():
            raise ValueError('Forbidden symlink in release: ' + rel)
        if path.lstat().st_mode & 0o7000:
            raise ValueError('Forbidden setuid/setgid/sticky mode in release: ' + rel)
        if path.name.startswith('.') or path.name == '__pycache__':
            raise ValueError('Unexpected hidden or cache entry in release: ' + rel)
        if path == allowed_pkg and path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix in FORBIDDEN_SUFFIXES:
            if suffix in ('.mmdb', '.dat') and rel in allowed_geo:
                pass
            else:
                raise ValueError('Unexpected release content: ' + rel)
        if path.is_file():
            _check_no_path_leaks(path.read_bytes(), rel)


def verify_zip(archive, title, full=False):
    if archive.is_symlink() or not archive.is_file():
        raise ValueError('Release archive is not a regular file')
    zip_size = archive.stat().st_size
    if not full and zip_size > LITE_MAX_ARCHIVE_BYTES:
        raise ValueError(f'Lite ZIP exceeds 64 MiB limit: {zip_size} > {LITE_MAX_ARCHIVE_BYTES}')

    with zipfile.ZipFile(archive, 'r') as zf:
        entries = zf.infolist()

    if not full and len(entries) > LITE_MAX_ENTRIES:
        raise ValueError(f'Lite ZIP exceeds 1024 entries: {len(entries)}')
    unpacked_bytes = sum(e.file_size for e in entries)
    if not full and unpacked_bytes > LITE_MAX_UNPACKED_BYTES:
        raise ValueError(f'Lite ZIP exceeds 160 MiB unpacked limit: {unpacked_bytes} > {LITE_MAX_UNPACKED_BYTES}')

    top_files = set()
    top_dirs = set()
    for entry in entries:
        if entry.orig_filename != entry.filename or (entry.flag_bits & 1):
            raise ValueError('Unsafe ZIP entry metadata: ' + entry.filename)
        parts = entry.filename.removesuffix('/').split('/')
        if parts[0] != title or any(
            p in ('', '.', '..') or p.startswith('.') or p == '__pycache__' or '\\' in p or ':' in p
            for p in parts
        ):
            raise ValueError('Unexpected ZIP entry path: ' + entry.filename)
        mode = entry.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise ValueError('Forbidden symlink in ZIP: ' + entry.filename)
        if mode & 0o7000:
            raise ValueError('Forbidden setuid/setgid/sticky in ZIP: ' + entry.filename)
        if not entry.is_dir() and not stat.S_ISREG(mode):
            raise ValueError('Non-regular file in ZIP: ' + entry.filename)
        lower = entry.filename.lower()
        if lower.endswith(('.py', '.pyc', '.pyo', '.yaml', '.yml')):
            raise ValueError('Forbidden file type in ZIP: ' + entry.filename)
        if len(parts) == 2:
            if entry.is_dir():
                top_dirs.add(parts[1])
            else:
                top_files.add(parts[1])

    if top_files != TOP_LEVEL_FILES:
        raise ValueError(f'ZIP top-level files must be strictly {sorted(TOP_LEVEL_FILES)}, got {sorted(top_files)}')
    if top_dirs != set(APPS):
        raise ValueError(f'ZIP top-level apps must be {sorted(APPS)}, got {sorted(top_dirs)}')


def _sign_and_stage_manifest(temp, out, manifest_name, artifact_name, digest, sign):
    manifest = temp / manifest_name
    line = f'{digest}  {artifact_name}\n'
    data = line.encode('utf-8')
    if len(data) > MAX_MANIFEST_BYTES or data.count(b'\n') != 1:
        raise ValueError('Invalid single-line manifest format: ' + manifest_name)
    manifest.write_bytes(data)
    signature = temp / (manifest_name + '.sig')
    if sign:
        key = Path.home() / '.config/clash-monitor-signing/releases'
        if key.is_symlink() or not key.is_file() or key.stat().st_mode & 0o077 or key.stat().st_uid != os.getuid():
            raise ValueError('Release signing key not protected')
        subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'sign', '-f', str(key), '-n', 'clash-monitor-release',
                        str(manifest)], check=True)
        from delivery import verify_manifest
        if verify_manifest(manifest.read_bytes(), signature.read_bytes(), artifact_name) != digest:
            raise ValueError('Release signature verification failed for ' + manifest_name)
    elif (out / signature.name).exists():
        raise ValueError('Refusing to replace an existing signed release with an unsigned build')
    return manifest, (signature if sign else None)


def stage_mihomo_source(temp, mihomo, out, options):
    src_tar = mihomo['source_tarball']
    staged_tar = temp / src_tar.name
    shutil.copyfile(src_tar, staged_tar)
    staged_tar.chmod(0o644)
    h = hashlib.sha256()
    with staged_tar.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    digest = h.hexdigest()
    if digest != mihomo['source_sha256']:
        raise ValueError('Mihomo source tarball changed during staging')
    manifest, signature = _sign_and_stage_manifest(
        temp, out, MIHOMO_SOURCE_MANIFEST_NAME, staged_tar.name, digest, options.sign
    )
    items = [staged_tar, manifest] + ([signature] if signature else [])
    return items, digest


def _validate_release_cli_options(options):
    if getattr(options, 'cm_core_only', False):
        if getattr(options, 'with_mihomo', None):
            raise ValueError('--cm-core-only cannot be combined with --with-mihomo')
        return
    if not getattr(options, 'with_mihomo', None):
        if getattr(options, 'sign', False):
            raise ValueError(
                'Signed 0.7.0 public releases require --with-mihomo with finalized '
                'scripts/mihomo-pin.json and root LICENSE (Gate 0 / Gate 1)'
            )
        if not getattr(options, 'allow_without_mihomo', False):
            raise ValueError(
                'Official 0.7.0 public release builds require --with-mihomo '
                '(Gate 0 / Gate 1); pass --allow-without-mihomo only for unsigned '
                'pre-pin dry runs'
            )


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--sign', action='store_true', help='Sign the checksum with the private release key')
    args.add_argument('--with-santa', type=Path, metavar='DIRECTORY',
                      help='Also create the Full ZIP from a pinned official package and license files')
    args.add_argument('--with-mihomo', type=Path, metavar='DIRECTORY',
                      help='Bundle pinned arm64 mihomo + GPLv3 notices and publish corresponding source archive')
    args.add_argument('--cm-core-only', action='store_true',
                      help='Package zero-GPL pure-Rust cm-core release without Go Mihomo')
    args.add_argument('--allow-without-mihomo', action='store_true',
                      help='Explicit unsigned pre-pin M4 dry-run opt-out (forbidden with --sign)')
    options = args.parse_args()
    _validate_release_cli_options(options)
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise ValueError('Build on an Apple Silicon Mac')
    if output('git', 'status', '--porcelain'):
        raise ValueError('Commit or isolate pending changes before packaging')
    commit = output('git', 'rev-parse', 'HEAD')
    destination = ROOT / 'build/releases'
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination) as base:
        temp = Path(base)
        source = temp / 'source'
        source.mkdir()
        with tempfile.TemporaryFile() as tree:
            subprocess.run(['git', 'archive', '--format=tar', commit], cwd=ROOT, stdout=tree, check=True)
            tree.seek(0)
            subprocess.run(['/usr/bin/tar', '-xf', '-'], cwd=source, stdin=tree, check=True)

        sdk = _resolve_sdk(source)
        mihomo = prepare_mihomo_assets(source, options.with_mihomo) if options.with_mihomo else None
        pin = mihomo['pin'] if mihomo else None

        build_env = dict(os.environ, CFC_PUBLIC_RELEASE='1', SDKROOT=sdk)
        build_env.pop('CM_MIHOMO_SHA256', None)
        if mihomo:
            build_env['CFC_MIHOMO_DIR'] = str(mihomo['dir'])
            build_env.pop('CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV', None)
            build_env.pop('CFC_CM_CORE_ONLY', None)
        elif getattr(options, 'cm_core_only', False):
            build_env.pop('CFC_MIHOMO_DIR', None)
            build_env.pop('CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV', None)
            build_env['CFC_CM_CORE_ONLY'] = '1'
        else:
            build_env.pop('CFC_MIHOMO_DIR', None)
            build_env.pop('CFC_CM_CORE_ONLY', None)
            build_env['CFC_ALLOW_UNPINNED_PRE_MIHOMO_DEV'] = '1'

        subprocess.run(['/bin/bash', 'build.sh'], cwd=source, check=True, env=build_env)
        version = signed_version(source / 'build')
        title = f'Clash-Monitor-{version}-macOS-arm64'
        folder = temp / title
        folder.mkdir()
        for name in APPS:
            shutil.copytree(source / 'build' / name, folder / name, symlinks=True)
        shutil.copyfile(source / 'docs/INSTALL.md', folder / 'INSTALL.md')

        source_lines = [f'https://github.com/Ray-hola/clash-monitor/commit/{commit}']
        if mihomo:
            source_lines.append('')
            source_lines.append(f'Mihomo corresponding source archive: {mihomo["source_tarball"].name}')
            source_lines.append(f'Mihomo corresponding source SHA-256: {mihomo["source_sha256"]}')
            source_lines.append(f'Mihomo source manifest: {MIHOMO_SOURCE_MANIFEST_NAME}')
            source_lines.append(mihomo['notices']['MIHOMO-SOURCE.txt'].strip())
        (folder / 'SOURCE.txt').write_text('\n'.join(source_lines) + '\n', encoding='utf-8')

        notices(source, folder, mihomo=mihomo, sdk=sdk)
        sys.path.insert(0, str(source / 'Sources'))

        out = destination / commit
        staged_groups = []
        lite_items, lite_digest = stage_package(
            folder, version, out, options, full=False, with_mihomo=bool(mihomo), pin=pin
        )
        staged_groups.append((lite_items, lite_digest))
        if options.with_santa:
            full = temp / (title + '-Full')
            folder.rename(full)
            bundle_santa(full, options.with_santa)
            full_items, full_digest = stage_package(
                full, version, out, options, full=True, with_mihomo=bool(mihomo), pin=pin
            )
            staged_groups.append((full_items, full_digest))
        if mihomo:
            mihomo_items, mihomo_digest = stage_mihomo_source(temp, mihomo, out, options)
            staged_groups.append((mihomo_items, mihomo_digest))

        out.mkdir(exist_ok=True)
        for items, digest in staged_groups:
            primary = items[0]
            for item in items:
                item.replace(out / item.name)
            print(f'{commit}\n{out / primary.name}\n{digest}')


def stage_package(folder, version, out, options, full=False, with_mihomo=False, pin=None):
    temp, title = folder.parent, folder.name
    verify(folder, version, full=full, with_mihomo=with_mihomo, pin=pin)
    archive = temp / (title + '.zip')
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(folder.rglob('*')):
            z.write(path, path.relative_to(temp))
    verify_zip(archive, title, full=full)
    extracted = temp / ('check-' + title)
    subprocess.run(['/usr/bin/ditto', '-x', '-k', str(archive), str(extracted)], check=True)
    verify(extracted / title, version, full=full, with_mihomo=with_mihomo, pin=pin)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest_name = 'SHA256SUMS-Full.txt' if full else 'SHA256SUMS.txt'
    manifest, signature = _sign_and_stage_manifest(
        temp, out, manifest_name, archive.name, digest, options.sign
    )
    items = [archive, manifest] + ([signature] if signature else [])
    return items, digest


if __name__ == '__main__':
    main()
