"""Build a macOS arm64 ZIP. Only --sign uses the local dedicated release key."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
import argparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from monitor_retention import APPS, signed_version

ROOT = Path(__file__).resolve().parents[1]
RUST = Path.home() / '.cargo/bin'
ARCH = 'aarch64-apple-darwin'


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def notices(source, folder):
    common = ['--offline', '--locked', '--manifest-path', 'checks-rs/Cargo.toml']
    metadata = json.loads(output(RUST / 'cargo', 'metadata', '--format-version', '1',
                                 '--filter-platform', ARCH, *common, cwd=source))
    tree = output(RUST / 'cargo', 'tree', '--target', ARCH, '--edges', 'normal,build',
                  '--format', '{p}', '--prefix', 'none', *common, cwd=source)
    names = {line.removesuffix(' (*)').removesuffix(' (proc-macro)')
             for line in tree.splitlines() if not line.startswith('cfc-checks ')}
    sections = []
    for item in metadata['packages']:
        name = item['name'] + ' v' + item['version']
        if name not in names:
            continue
        names.remove(name)
        path = Path(item['manifest_path']).parent
        texts = [file.read_text() for file in sorted(path.iterdir())
                 if file.is_file() and file.name.startswith(('LICENSE', 'COPYING', 'NOTICE'))]
        if not texts:
            raise ValueError('Missing notice for ' + name)
        sections.append('\n'.join([name, item['license'], *texts]))
    if names:
        raise ValueError('Missing dependency notices: ' + repr(names))
    (folder / 'Third-Party-Notices.txt').write_text('\n\n'.join(sections))
    sysroot = Path(output(RUST / 'rustc', '--print', 'sysroot', cwd=source))
    shutil.copyfile(sysroot / 'share/doc/rust/COPYRIGHT-library.html', folder / 'Rust-Notices.html')


SANTA_NOTICES = {
    'SantaLicense.txt': '8c6db340475136df3c1201d458fa5755698eace76e510471ecc9d857d6083dac',
    'ThirdPartyLicenses.txt': '2c15cad129a96ac6aa400cbc4a542c99f045ee07f9ff22d29ebc89d4e3fbc572',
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
    subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', app], check=True)


def verify(folder, version, full=False):
    if signed_version(folder) != version:
        raise ValueError('Version mismatch')
    icon = (folder / 'Clash Monitor.app/Contents/Resources/AppIcon.icns').read_bytes()
    for app, (_, executable) in APPS.items():
        contents = folder / app / 'Contents'
        if (contents / 'Resources/AppIcon.icns').read_bytes() != icon:
            raise ValueError('Unexpected local icon in ' + app)
        binaries = [contents / 'MacOS' / executable]
        if app == 'Clash Monitor.app':
            for filename in ('guard.py', 'setup_checks.py', 'santa_policy.py', 'Claude Code.command',
                             'resident.py', 'relay.py', 'delivery.py', 'handoff.py', 'failover.py', 'release_signers',
                             'monitor_retention.py'):
                if not (contents / 'Resources' / filename).is_file():
                    raise ValueError('Missing setup dependency: ' + filename)
            binaries.extend([contents / 'MacOS/cfc-checks', contents / 'Frameworks/CMStatus.dylib'])
        for path in binaries:
            if output('/usr/bin/lipo', '-archs', path) != 'arm64':
                raise ValueError('Wrong architecture for ' + path.name)
            if not os.access(path, os.X_OK):
                raise ValueError('Missing executable mode for ' + path.name)
        if any((folder / app).rglob('*.app')):
            raise ValueError('Unexpected nested app')
    allowed_pkg = None
    if full:
        import delivery
        allowed_pkg = folder / 'Clash Monitor.app/Contents/Resources/Installers' / delivery.SANTA_FILE
        delivery.verify_santa(allowed_pkg)
        for name, digest in SANTA_NOTICES.items():
            if hashlib.sha256((allowed_pkg.parent / name).read_bytes()).hexdigest() != digest:
                raise ValueError('Unexpected Santa notice')
    forbidden = [os.fsencode(Path.home()) + b'/', b'/private/var/folders/']
    for path in folder.rglob('*'):
        if path == allowed_pkg and path.is_file() and not path.is_symlink():
            continue
        if path.is_symlink() or path.name.startswith('.') or path.suffix in {
                '.log', '.pyc', '.pkg', '.mobileconfig', '.systemextension', '.yaml', '.yml'}:
            raise ValueError('Unexpected release content: ' + path.name)
        if path.is_file():
            data = path.read_bytes()
            if any(token in data for token in forbidden):
                raise ValueError('Build machine path in ' + path.name)


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--sign', action='store_true', help='Sign the checksum with the private release key')
    args.add_argument('--with-santa', type=Path, metavar='DIRECTORY',
                      help='Also create the Full ZIP from a pinned official package and license files')
    options = args.parse_args()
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
        subprocess.run(['/bin/bash', 'build.sh'], cwd=source, check=True,
                       env=dict(os.environ, CFC_PUBLIC_RELEASE='1'))
        version = signed_version(source / 'build')
        title = f'Clash-Monitor-{version}-macOS-arm64'
        folder = temp / title
        folder.mkdir()
        for name in APPS:
            shutil.copytree(source / 'build' / name, folder / name, symlinks=True)
        shutil.copyfile(source / 'docs/INSTALL.md', folder / 'INSTALL.md')
        (folder / 'SOURCE.txt').write_text(f'https://github.com/Ray-hola/clash-monitor/commit/{commit}\n')
        notices(source, folder)
        sys.path.insert(0, str(source / 'Sources'))
        package(folder, version, destination, commit, options)
        if options.with_santa:
            full = temp / (title + '-Full')
            folder.rename(full)
            bundle_santa(full, options.with_santa)
            package(full, version, destination, commit, options, full=True)


def package(folder, version, destination, commit, options, full=False):
    temp, title = folder.parent, folder.name
    verify(folder, version, full)
    archive = temp / (title + '.zip')
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for path in sorted(folder.rglob('*')):
            z.write(path, path.relative_to(temp))
    extracted = temp / ('check-' + title)
    subprocess.run(['/usr/bin/ditto', '-x', '-k', archive, extracted], check=True)
    verify(extracted / title, version, full)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    out = destination / commit
    out.mkdir(exist_ok=True)
    manifest = temp / ('SHA256SUMS-Full.txt' if full else 'SHA256SUMS.txt')
    manifest.write_text(f'{digest}  {archive.name}\n')
    signature = temp / (manifest.name + '.sig')
    if options.sign:
        key = Path.home() / '.config/clash-monitor-signing/releases'
        if key.is_symlink() or not key.is_file() or key.stat().st_mode & 0o077 or key.stat().st_uid != os.getuid():
            raise ValueError('Release signing key not protected')
        subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'sign', '-f', key, '-n', 'clash-monitor-release',
                        manifest], check=True)
        from delivery import verify_manifest
        if verify_manifest(manifest.read_bytes(), signature.read_bytes(), archive.name) != digest:
            raise ValueError('Release signature verification failed')
    elif (out / signature.name).exists():
        raise ValueError('Refusing to replace an existing signed release with an unsigned build')
    for item in [archive, manifest] + ([signature] if options.sign else []):
        item.replace(out / item.name)
    print(f'{commit}\n{out / archive.name}\n{digest}')


if __name__ == '__main__':
    main()
