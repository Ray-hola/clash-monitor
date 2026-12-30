"""Fetch Claude Desktop only through the live application gateway.

The ordinary user stores an archive, never an executable update helper. The
protected launcher rechecks the signed app after dropping privileges.
"""
import asyncio
import contextlib
import fcntl
import hashlib
import http.client
import json
import logging
import os
from pathlib import Path
import plistlib
import re
import shutil
import ssl
import stat
import subprocess
import tempfile
import time
import zipfile

import claude_runtime as runtime

API = 'api.anthropic.com'
FEED = '/api/desktop/darwin/universal/zip/latest/redirect'
CDN = 'downloads.claude.ai'
GITHUB = 'api.github.com'
REPO = 'Ray-hola/clash-monitor'
STABLE = f'/repos/{REPO}/releases/latest'
RELEASES = f'/repos/{REPO}/releases?per_page=1'
VERSION = r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}'
RELEASE = re.compile(r'https://downloads\.claude\.ai(/releases/darwin/universal/(' +
                     VERSION + r')/Claude-[0-9a-f]{40}\.zip)')
LIMIT = 768 << 20
EXPANDED = 2304 << 20
TIMEOUT = 900
LOG = logging.getLogger('cfc.gateway')


class UpdateError(ValueError):
    """Only fixed, non-sensitive error descriptions may be shown in the UI."""


def number(version):
    if not isinstance(version, str) or not re.fullmatch(VERSION, version):
        raise UpdateError('无法确认 Claude Desktop 版本号')
    return tuple(map(int, version.split('.')))


def version(app):
    info = app / 'Contents/Info.plist'
    if info.resolve(strict=True) != info or not info.is_file() or info.stat().st_size > 2 << 20:
        raise UpdateError('应用版本信息路径异常')
    values = plistlib.loads(info.read_bytes())
    if (values.get('CFBundleIdentifier') != runtime.DESKTOP or
            values.get('CFBundleExecutable') != 'Claude'):
        raise UpdateError('下载的应用不是 Claude Desktop')
    value = values.get('CFBundleShortVersionString')
    number(value)
    return value


@contextlib.contextmanager
def request(port, host, path, offset=0, tag=None):
    # The only TCP destination is the already listening gate. No URL handler,
    # automatic redirect, proxy environment, cookies or direct DNS fallback.
    if (type(port) is not int or not 1 <= port <= 65535 or port in (7893, 17893)
            or not ((host == API and path == FEED) or
                    (host == GITHUB and path in (STABLE, RELEASES) and not offset) or
                    (host == CDN and RELEASE.fullmatch('https://' + CDN + path)))):
        raise UpdateError('更新请求的入口或地址不受信任')
    context = ssl.create_default_context(cafile='/private/etc/ssl/cert.pem')
    connection = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=25)
    try:
        connection.set_tunnel(host, 443)
        headers = {'Host': host, 'Accept-Encoding': 'identity'}
        if host == GITHUB:
            headers.update({'User-Agent': 'Clash-Monitor', 'Accept': 'application/vnd.github+json'})
        if offset:
            headers.update({'Range': f'bytes={offset}-', 'If-Range': tag})
        connection.request('GET', path, headers=headers)
        with connection.getresponse() as response:
            yield response
    finally:
        connection.close()


def latest(port):
    with request(port, API, FEED) as response:
        if response.status not in (302, 307):
            raise UpdateError(f'官方版本查询失败，HTTP {response.status}')
        match = RELEASE.fullmatch(response.getheader('Location', ''))
        if not match:
            raise UpdateError('官方返回的下载地址未通过校验')
        return match[2], match[1]


def monitor_release(port, check):
    """Return only a stable version. Treat a missing/inaccessible repo as an error."""
    for endpoint in (STABLE, RELEASES):
        check()
        with request(port, GITHUB, endpoint) as response:
            if response.status == 404 and endpoint == STABLE:
                continue
            if response.status != 200:
                raise UpdateError(f'GitHub 检查失败，HTTP {response.status}')
            data = response.read(262145)
            if len(data) > 262144:
                raise UpdateError('GitHub 发布信息超出大小限制')
        check()
        try:
            record = json.loads(data)
            if endpoint == RELEASES:
                if record == [] or (isinstance(record, list) and len(record) == 1 and
                                    isinstance(record[0], dict) and record[0].get('prerelease') is True):
                    return None
                raise ValueError
            tag = record.get('tag_name') if isinstance(record, dict) else None
            if (not isinstance(tag, str) or not re.fullmatch('v?' + VERSION, tag)
                    or record.get('draft') is not False or record.get('prerelease') is not False
                    or record.get('html_url') != f'https://github.com/{REPO}/releases/tag/{tag}'):
                raise ValueError
            return tag.removeprefix('v')
        except (ValueError, TypeError):
            raise UpdateError('GitHub 发布信息无法核实') from None


def fetch(port, path, archive, check, notify, retry):
    copied, total, tag = 0, None, None
    with archive.open('xb') as stream:
        archive.chmod(0o600)
        for attempt in range(2):
            check()
            try:
                with request(port, CDN, path, copied, tag) as response:
                    if (not response.length or response.length > LIMIT or response.chunked or
                            response.getheader('Content-Encoding', 'identity') != 'identity'):
                        raise UpdateError('安装包大小或编码异常')
                    if copied:
                        if (response.status != 206 or response.length != total - copied
                                or response.getheader('ETag') != tag
                                or response.getheader('Content-Range') != f'bytes {copied}-{total-1}/{total}'):
                            raise UpdateError('续传数据与原安装包不一致，已停止')
                    elif response.status == 200:
                        total = response.length
                        tag = response.getheader('ETag', '')
                        if shutil.disk_usage(archive.parent).free < total + EXPANDED:
                            raise UpdateError('磁盘空间不足，请预留 3 GB')
                    else:
                        raise UpdateError(f'官方下载失败，HTTP {response.status}')
                    while copied < total:
                        check()
                        data = response.read(min(256 << 10, total - copied))
                        if not data:
                            raise http.client.IncompleteRead(b'')
                        stream.write(data)
                        copied += len(data)
                        notify(copied, total)
                break
            except (TimeoutError, ConnectionResetError, http.client.IncompleteRead):
                if attempt:
                    raise UpdateError('下载中断，重试后仍无法完成') from None
                check()
                if not re.fullmatch(r'"[A-Za-z0-9_.-]{1,128}"', tag or ''):
                    copied = 0
                    stream.seek(0)
                    stream.truncate()
                retry()
        stream.flush()
        os.fsync(stream.fileno())


def unpack(archive, folder, check):
    # Extract regular files first, with exclusive creation. No member can be
    # written through a symlink. Only internal framework links are permitted.
    links = []
    with zipfile.ZipFile(archive) as package:
        files = package.infolist()
        if len(files) > 50000 or sum(item.file_size for item in files) > EXPANDED:
            raise UpdateError('安装包展开后过大')
        for item in files:
            check()
            name = item.filename
            parts = name.removesuffix('/').split('/')
            if (parts[0] != 'Claude.app' or any(p in ('', '.', '..') for p in parts)
                    or '\\' in name or ':' in name or item.orig_filename != name
                    or item.flag_bits & 1):
                raise UpdateError('安装包包含异常路径')
            target = folder.joinpath(*parts)
            mode = item.external_attr >> 16
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if stat.S_ISLNK(mode):
                if item.file_size > 1024:
                    raise UpdateError('安装包链接异常')
                value = package.read(item).decode()
                if not value or value.startswith('/') or '\0' in value:
                    raise UpdateError('安装包包含外部链接')
                links.append((target, value))
            elif stat.S_IFMT(mode) in (0, stat.S_IFREG) and not mode & 0o6000:
                with package.open(item) as src, target.open('xb') as dst:
                    while True:
                        chunk = src.read(1 << 20)
                        if not chunk:
                            break
                        check()
                        dst.write(chunk)
                if target.stat().st_size != item.file_size:
                    raise UpdateError('安装包解压不完整')
                target.chmod(0o755 if mode & 0o111 else 0o644)
            else:
                raise UpdateError('安装包含有特殊文件')
        for target, value in links:
            target.symlink_to(value)
        for target, _ in links:
            if not target.resolve(strict=True).is_relative_to(folder / 'Claude.app'):
                raise UpdateError('安装包链接超出应用目录')


def verify_release(folder, expected):
    app = folder / 'Claude.app'
    if version(app) != expected:
        raise UpdateError('安装包版本与官方发布版本不一致')
    try:
        runtime.verify_desktop(folder / runtime.MAIN)
    except ValueError:
        raise UpdateError('Anthropic 开发团队、应用标识或完整签名验证失败') from None
    if subprocess.run(['/usr/bin/lipo', str(folder / runtime.MAIN), '-verify_arch', 'arm64'],
                      capture_output=True, timeout=10).returncode:
        raise UpdateError('此版本不支持 Apple 芯片')
    if subprocess.run(['/usr/sbin/spctl', '--assess', '--type', 'execute', str(app)],
                      capture_output=True, timeout=15).returncode:
        raise UpdateError('macOS 未通过此版本的安全评估，已保留原版')


def storage(support):
    root = support / 'DesktopUpdates'
    root.mkdir(mode=0o700, exist_ok=True)
    info = root.lstat()
    if (not os.getuid() or root.resolve(strict=True) != root or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise UpdateError('更新目录权限或路径异常')
    return root


@contextlib.contextmanager
def locked(root):
    # Serialize launcher, update and rollback without creating a writable lock file.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def receipt(root, slot='current', *, for_download=False):
    if slot not in ('current', 'pending', 'previous'):
        raise UpdateError('未知的更新位置')
    current = root / slot
    if not os.path.lexists(current):
        return None
    path = current / 'release.json'
    archive = current / 'Claude.zip'
    if (current.is_symlink() or not current.is_dir() or current.stat().st_uid != os.getuid()
            or current.stat().st_mode & 0o077
            or any(item not in (path, archive) or item.is_symlink() or not item.is_file()
                   for item in current.iterdir())):
        raise UpdateError('更新目录含异常路径，未覆盖')
    try:
        if (not path.is_file() or path.stat().st_size > 1024 or not archive.is_file()
                or not 0 < archive.stat().st_size <= LIMIT):
            raise ValueError
        saved = json.loads(path.read_bytes())
        number(saved['version'])
        if not re.fullmatch('[0-9a-f]{64}', saved['sha256']):
            raise ValueError
        return saved
    except (ValueError, KeyError, TypeError):
        if for_download:
            return None
        raise UpdateError('更新记录无效，请重新下载') from None


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as src:
        for block in iter(lambda: src.read(1 << 20), b''):
            result.update(block)
    return result.hexdigest()


def publish(stage, expected, check):
    """Keep the active release and its fallback until the new process is healthy."""
    number(expected)
    root = stage.parent
    archive = stage / 'Claude.zip'
    before = runtime.fingerprint(archive)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        unpack(archive, Path(tmp), check)
        verify_release(Path(tmp), expected)
    value = dict(version=expected, sha256=digest(archive))
    if before != runtime.fingerprint(archive):
        raise UpdateError('核验期间安装包发生变化')
    (stage / 'release.json').write_text(json.dumps(value))
    with locked(root):
        old = receipt(root, for_download=True)
        pending = receipt(root, 'pending', for_download=True)
        if any(r and number(r['version']) > number(expected) for r in (old, pending)):
            raise UpdateError('拒绝覆盖较新的已验证版本')
        target = 'pending' if old and old['version'] != expected else 'current'
        check()
        replace_slot(stage, root / target)


def replace_slot(stage, target):
    if target.exists():
        runtime._swap(stage, target)
    else:
        stage.rename(target)


def intact(root, slot, record):
    path = root / slot / 'Claude.zip'
    before = runtime.fingerprint(path)
    if (digest(path) != record['sha256'] or runtime.fingerprint(path) != before
            or receipt(root, slot) != record):
        raise UpdateError('安装包已变动，请重新安全更新')
    return path


def requested_rollback(root, current, pending):
    return bool(current and pending and pending.get('rollbackFrom') == current['sha256']
                and receipt(root, 'previous') == {
                    'version': pending['version'], 'sha256': pending['sha256']})


def queue_rollback(root, expected, check):
    with locked(root):
        current = receipt(root)
        previous = receipt(root, 'previous')
        receipt(root, 'pending')  # Reject unowned or malformed slots before any swap.
        if not current or not previous or previous['version'] != expected:
            raise UpdateError('回滚版本已变化，请重新检查')
        archive = intact(root, 'previous', previous)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            stage = Path(tmp)
            subprocess.run(['/bin/cp', '-c', str(archive), str(stage / 'Claude.zip')],
                           check=True, capture_output=True, timeout=20)
            if digest(stage / 'Claude.zip') != previous['sha256']:
                raise UpdateError('回滚包校验失败')
            with tempfile.TemporaryDirectory(dir=root) as tmp_app:
                unpack(stage / 'Claude.zip', Path(tmp_app), check)
                verify_release(Path(tmp_app), expected)
            data = dict(version=expected, sha256=previous['sha256'], rollbackFrom=current['sha256'])
            (stage / 'release.json').write_text(json.dumps(data))
            check()
            replace_slot(stage, root / 'pending')


def confirm(support, running, check):
    """Only the parent that observed protected exec and a live PID can commit."""
    root = storage(support)
    with locked(root):
        pending = receipt(root, 'pending')
        if not pending:
            return False
        current = receipt(root)
        if not current or pending['version'] != running:
            return False
        if (number(running) <= number(current['version'])
                and not requested_rollback(root, current, pending)):
            raise UpdateError('没有对应的回滚确认，未切换版本')
        receipt(root, 'previous')
        for slot, record in [('current', current), ('pending', pending)]:
            intact(root, slot, record)
        # A validated hard link preserves the last working archive during every
        # rename. If interrupted the old current or the new backup remains usable.
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            backup = Path(tmp)
            os.link(root / 'current/Claude.zip', backup / 'Claude.zip', follow_symlinks=False)
            (backup / 'release.json').write_text(json.dumps(dict(
                version=current['version'], sha256=current['sha256'])))
            check()
            runtime._swap(root / 'current', root / 'pending')
            try:
                replace_slot(backup, root / 'previous')
            except BaseException:
                runtime._swap(root / 'current', root / 'pending')
                raise
        # Only discard the displaced current when its exact backup exists.
        if (receipt(root, 'pending') == current and
                os.path.samefile(root / 'pending/Claude.zip', root / 'previous/Claude.zip')):
            shutil.rmtree(root / 'pending')
        LOG.info('Claude Desktop 更新已完成 · 当前 %s · 回滚 %s', running, current['version'])
        return True


@contextlib.contextmanager
def native_source(installed, directory, support):
    """Do not activate a legacy download over a signed native installation."""
    root = storage(support)
    with locked(root):
        active = receipt(root)
        pending = receipt(root, 'pending')
        if requested_rollback(root, active, pending):
            # Only a separately confirmed rollback may unpack an archive.
            with selected_source(installed, directory, root) as selected:
                yield selected
            return
        mirror = directory / 'Claude.app'
        if os.path.lexists(mirror):
            before = version(mirror)
            runtime.verify_desktop(directory / runtime.MAIN)
            if version(mirror) != before or (active and number(before) < number(active['version'])):
                raise UpdateError('Claude 版本变化或低于已验证版本，未替换应用')
            yield mirror
            return
        if active or pending or installed is None:
            raise UpdateError('未找到受保护的 Claude，已停止启动，未自动重新安装')
        # First enrolment only, from an already installed, verified app.
        runtime.verify_desktop(installed / 'Contents/MacOS/Claude')
        yield installed


@contextlib.contextmanager
def source(installed, directory, support):
    """Called with the protected group and the desktop launch lock held."""
    root = storage(support)
    with locked(root):
        with selected_source(installed, directory, root) as selected:
            yield selected


@contextlib.contextmanager
def selected_source(installed, directory, root):
    active = receipt(root)
    pending = receipt(root, 'pending')
    rollback = requested_rollback(root, active, pending)
    slot = ('pending' if pending and (rollback or not active or
            number(pending['version']) > number(active['version'])) else 'current')
    saved = pending if slot == 'pending' else active
    mirror = directory / 'Claude.app'
    base = number(version(installed)) if installed else (-1,)
    preferred = max(base, number(saved['version'])) if saved else base
    if not rollback and mirror.exists():
        running = number(version(mirror))
        if running > base and running >= preferred:
            runtime.verify_desktop(directory / runtime.MAIN)
            yield mirror
            return
    if not rollback and installed and preferred == base:
        yield installed
        return
    if not saved:
        raise UpdateError('未找到已验证的 Claude Desktop，请先安全更新')
    archive = intact(root, slot, saved)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        unpack(archive, folder, lambda: None)
        verify_release(folder, saved['version'])
        yield folder / 'Claude.app'


def update_error(exc):
    if isinstance(exc, UpdateError):
        return str(exc)
    if isinstance(exc, ssl.SSLError):
        return '官方服务器 TLS 校验失败'
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return '下载或核验超时，请稍后重试'
    if isinstance(exc, (zipfile.BadZipFile, zipfile.LargeZipFile)):
        return '安装包格式或完整性异常'
    if isinstance(exc, OSError):
        return f'更新请求或文件操作失败（{type(exc).__name__}，{exc.errno}）'
    return '无法完成更新核验，保留原版本'


class Updater:
    def __init__(self, *, native=False):
        self.native = native
        self.verified_version = ''
        self.state = dict(phase='idle')
        self.task = None
        self.cancelled = False

    def start(self, app, support, installed, prepare, rollback=False):
        if self.task and not self.task.done():
            return
        if self.native and prepare:
            raise UpdateError('请在 Claude 的应用菜单中检查更新，Monitor 不会下载或替换应用')
        approved = self.state.get('latest') if prepare else None
        restore = self.state.get('previous') if rollback else None
        if rollback and not restore:
            return
        if prepare and (self.state.get('phase') != 'available' or not approved):
            return
        port = app.gate.server.sockets[0].getsockname()[1]
        generation = app.gate.generation
        self.cancelled = False
        self.state = dict(phase='checking', detail='正在通过专用网关检查官方版本…')

        def check():
            if self.cancelled:
                raise UpdateError('已取消，原版本未变')
            if (generation != app.gate.generation or not app.gate.permitted()
                    or not app.audit_current() or not app.santa_state()['ok']):
                raise UpdateError('网关或启动保护已变化，请等待保护恢复后重试')

        self.task = asyncio.create_task(asyncio.to_thread(
            self.run, support, installed, port, approved, check, restore))

    def run(self, support, installed, port, approved, check, restore=None):
        deadline = time.monotonic() + TIMEOUT

        def valid():
            check()
            if time.monotonic() >= deadline:
                raise UpdateError('更新超过 15 分钟，已停止')

        details = {}

        def report(phase, text, **extra):
            self.state = dict(phase=phase, detail=text, **details, **extra)
            if phase != 'downloading':
                LOG.info('Claude Desktop 安全更新 · %s', text)

        try:
            valid()
            root = storage(support)
            if self.native and not restore:
                current = receipt(root)
                pending = receipt(root, 'pending')
                previous = receipt(root, 'previous')
                details.update(original=self.verified_version, previous=previous['version'] if previous else '')
                if requested_rollback(root, current, pending):
                    intact(root, 'pending', pending)
                    valid()
                    report('prepared', '已验证回滚包，下次受保护启动时切换。', cached=pending['version'])
                else:
                    valid()
                    report('native', '在 Claude 菜单中选择“检查更新…”。更新后从受保护入口打开，启动前会复核签名。')
                return
            current = receipt(root, for_download=True)
            pending = receipt(root, 'pending', for_download=True)
            previous = receipt(root, 'previous')
            original = version(installed) if installed else ''
            if current and not installed:
                if digest(root / 'current/Claude.zip') == current['sha256']:
                    original = current['version']
            cached = pending['version'] if pending else ''
            details.update(original=original, cached=cached,
                           previous=previous['version'] if previous else '')
            if restore:
                report('verifying', '正在复核回滚包的签名和版本…')
                queue_rollback(root, restore, valid)
                details['cached'] = restore
                report('prepared', f'回滚包 {restore} 已验证，下次受保护启动时切换。')
                return
            if requested_rollback(root, current, pending):
                intact(root, 'pending', pending)
                valid()
                report('prepared', f'回滚包 {cached} 已就绪。下次受保护启动时切换。')
                return
            valid()
            release, path = latest(port)
            details['latest'] = release
            valid()
            if original and number(release) <= number(original):
                report('current', '当前已是最新或更高版本')
                return
            if pending and number(cached) >= number(release):
                if digest(root / 'pending/Claude.zip') == pending['sha256']:
                    valid()
                    report('prepared', f'{cached} 已准备好。下次从保护入口启动时使用。')
                    return
                details['cached'] = ''
            if approved != release:
                report('available', '发现新版。下载后会核验开发团队、应用标识和完整签名。')
                return
            with tempfile.TemporaryDirectory(dir=root, prefix='download-') as temp:
                stage = Path(temp)
                archive = stage / 'Claude.zip'
                def progress(done, total):
                    report('downloading', '正在通过专用网关下载…', done=done, total=total)
                fetch(port, path, archive, valid, progress,
                      lambda: report('checking', '下载中断，正在重新连接…'))
                valid()
                report('verifying', '正在核验应用签名和版本…')
                publish(stage, release, valid)
            details['cached'] = release
            report('prepared', f'{release} 已验证。完全退出 Claude 后，从保护入口重新打开即可。')
        except Exception as exc:
            report('failed', update_error(exc))
