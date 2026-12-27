"""Pinned release downloads. No direct DNS, cookies, proxy environment or URL handlers."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import plistlib
import re
import ssl
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from desktop_update import REPO, UpdateError, number
import santa_policy

HERE = Path(__file__).resolve().parent
SIGNERS = (HERE / 'release_signers').read_bytes()
SANTA_REPO = 'northpolesec/santa'
SANTA_PIN = '2026.11'
SANTA_SIZE = 58524602
SANTA_HASH = 'c72408b27bc6d1e03ba04e1636a76b68b59be2fa462d3ff02e216caf3867bf22'
SANTA_FILE = 'santa-' + SANTA_PIN + '.pkg'
MAX_ARCHIVE = 64 << 20


def get(port, host, path, maximum, check, progress=None, *, redirect=False):
    check()
    if (type(port) is not int or not 1 <= port <= 65535 or port in (7893, 17893)
            or host not in ('github.com', 'api.github.com', 'release-assets.githubusercontent.com')
            or not path.startswith('/') or path.startswith('//') or len(path) > 8192
            or not path.isascii() or any(ord(c) < 33 for c in path)):
        raise UpdateError('发布源或网关异常')
    context = ssl.create_default_context(cafile='/private/etc/ssl/cert.pem')
    conn = http.client.HTTPSConnection('127.0.0.1', port, context=context, timeout=25)
    try:
        conn.set_tunnel(host, 443)
        conn.request('GET', path, headers={'Host': host, 'Accept-Encoding': 'identity',
                                          'User-Agent': 'Clash-Monitor'})
        with conn.getresponse() as response:
            check()
            if response.status in (302, 307) and redirect and host == 'github.com':
                url = urlsplit(response.getheader('Location', ''))
                if (url.scheme != 'https' or url.netloc != 'release-assets.githubusercontent.com'
                        or not url.path.startswith('/github-production-release-asset/') or url.fragment):
                    raise UpdateError('发布包重定向地址异常')
                return get(port, url.netloc, url.path + '?' + url.query, maximum, check, progress)
            if response.status != 200:
                raise UpdateError(f'无法获取发布文件，HTTP {response.status}')
            size = int(response.getheader('Content-Length', '0'))
            if size < 0 or size > maximum:
                raise UpdateError('发布文件过大')
            body = bytearray()
            deadline = time.monotonic() + 300
            while True:
                check()
                if time.monotonic() > deadline:
                    raise UpdateError('下载超时')
                part = response.read(65536)
                check()
                if not part:
                    break
                body.extend(part)
                if len(body) > maximum:
                    raise UpdateError('发布文件超出大小限制')
                if progress:
                    progress(len(body), size)
            if not body or (size and len(body) != size):
                raise UpdateError('下载不完整')
            return bytes(body)
    finally:
        conn.close()


def verify_manifest(data, signature, name):
    if not re.fullmatch(b'[0-9a-f]{64}  ' + re.escape(name.encode()) + b'\n', data):
        raise UpdateError('校验清单与目标版本不符')
    with tempfile.TemporaryDirectory() as tmp:
        identities, sig = Path(tmp) / 'allowed', Path(tmp) / 'sig'
        identities.write_bytes(SIGNERS)
        sig.write_bytes(signature)
        result = subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', identities, '-I', 'clash-monitor',
                                 '-n', 'clash-monitor-release', '-s', sig], input=data, capture_output=True,
                                timeout=8, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        if result.returncode:
            raise UpdateError('未通过 Clash Monitor 发布签名验证')
    return data[:64].decode()


def monitor(port, version, check, progress):
    number(version)
    prefix = f'/{REPO}/releases/download/v{version}/'
    name = f'Clash-Monitor-{version}-macOS-arm64.zip'
    data = get(port, 'github.com', prefix + 'SHA256SUMS.txt', 1024, check, redirect=True)
    signature = get(port, 'github.com', prefix + 'SHA256SUMS.txt.sig', 4096, check, redirect=True)
    digest = verify_manifest(data, signature, name)
    archive = get(port, 'github.com', prefix + name, MAX_ARCHIVE, check, progress, redirect=True)
    if hashlib.sha256(archive).hexdigest() != digest:
        raise UpdateError('下载包与签名清单不一致')
    check()
    return archive


def santa_installed():
    if not santa_policy.CTL.exists():
        return ''
    santa_policy.validate_tool()
    info = santa_policy.CTL.parents[1] / 'Info.plist'
    value = plistlib.loads(info.read_bytes())['CFBundleShortVersionString']
    if not re.fullmatch(r'20\d{2}\.\d{1,2}(?:\.\d+)?', value):
        raise UpdateError('Santa 版本格式无法确认')
    return value


def santa_latest(port, check):
    repo = SANTA_REPO
    record = json.loads(get(port, 'api.github.com', f'/repos/{repo}/releases/latest', 262144, check))
    tag = record['tag_name']
    if (not re.fullmatch(r'20\d{2}\.\d{1,2}(?:\.\d+)?', tag) or record['draft'] is not False
            or record['prerelease'] is not False or record['html_url'] != f'https://github.com/{repo}/releases/tag/{tag}'):
        raise UpdateError('未确认 Santa 官方正式版本')
    return tag


def verify_santa(package):
    if (package.is_symlink() or package.stat().st_size != SANTA_SIZE
            or hashlib.sha256(package.read_bytes()).hexdigest() != SANTA_HASH):
        raise UpdateError('Santa 安装包与受信版本不一致')
    result = subprocess.run(['/usr/sbin/pkgutil', '--check-signature', package], capture_output=True,
                            text=True, timeout=40, env={'PATH': '/usr/bin:/bin:/usr/sbin', 'LC_ALL': 'C'})
    if result.returncode or not re.search(r'^\s*1\.\s*Developer ID Installer: [^\n]+ \(ZMCG7MLDV9\)\s*$',
                                          result.stdout, re.MULTILINE):
        raise UpdateError('Santa 安装包签名身份异常')
    result = subprocess.run(['/usr/sbin/spctl', '--assess', '--type', 'install', package],
                            capture_output=True, timeout=60)
    if result.returncode:
        raise UpdateError('macOS 未通过 Santa 安装包安全评估')


def santa_package(port, support, check, progress):
    data = get(port, 'github.com', f'/{SANTA_REPO}/releases/download/{SANTA_PIN}/{SANTA_FILE}',
               SANTA_SIZE, check, progress, redirect=True)
    path = support / SANTA_FILE
    with tempfile.TemporaryDirectory(dir=support) as temp:
        staged = Path(temp) / SANTA_FILE
        staged.write_bytes(data)
        staged.chmod(0o600)
        verify_santa(staged)
        check()
        if os.path.lexists(path) and (path.is_symlink() or not path.is_file() or
                path.stat().st_size != SANTA_SIZE or hashlib.sha256(path.read_bytes()).hexdigest() != SANTA_HASH):
            raise UpdateError('现有同名文件已保留，无法替换')
        os.replace(staged, path)
    return path
